use std::collections::BTreeSet;

use crate::index::FileId;

pub const RETRY_BASE_SECS: i64 = 5;
pub const RETRY_MAX_SECS: i64 = 15 * 60;
pub const MAX_AUTO_RETRIES: u32 = 8;
const MAX_QUEUE_JOBS: usize = 100_000;
const MAX_QUEUE_NAME_BYTES: usize = 4096;
const MAX_QUEUE_ERROR_BYTES: usize = 16 * 1024;
const MAX_QUEUE_PARTS: u32 = 1_000_000;
pub const MAX_QUEUE_FILE_BYTES: u64 = 128 * 1024 * 1024;

fn capped_error(error: &str) -> &str {
    if error.len() <= MAX_QUEUE_ERROR_BYTES {
        return error;
    }
    let mut end = MAX_QUEUE_ERROR_BYTES;
    while !error.is_char_boundary(end) {
        end -= 1;
    }
    &error[..end]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobState {
    Queued,
    Active,
    Paused,
    WaitingRetry,
    Done,
    Failed,
    Cancelled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadJob {
    pub id: u64,
    pub file_id: FileId,
    pub name: String,
    pub total_bytes: u64,
    pub parts_total: u32,
    pub parts_done: BTreeSet<u32>,
    pub state: JobState,
    pub attempts: u32,
    pub next_retry_unix: Option<i64>,
    pub created_unix: i64,
    pub last_error: Option<String>,
}

impl UploadJob {
    pub fn new(
        id: u64,
        file_id: FileId,
        name: String,
        total_bytes: u64,
        parts_total: u32,
        now_unix: i64,
    ) -> Self {
        Self {
            id,
            file_id,
            name,
            total_bytes,
            parts_total,
            parts_done: BTreeSet::new(),
            state: JobState::Queued,
            attempts: 0,
            next_retry_unix: None,
            created_unix: now_unix,
            last_error: None,
        }
    }

    pub fn is_finished(&self) -> bool {
        matches!(self.state, JobState::Done | JobState::Cancelled)
    }

    pub fn progress_percent(&self) -> u32 {
        if self.parts_total == 0 {
            return if self.state == JobState::Done { 100 } else { 0 };
        }
        ((self.parts_done.len() as u64 * 100 / self.parts_total as u64).min(100)) as u32
    }

    pub fn next_part(&self) -> Option<u32> {
        (0..self.parts_total).find(|p| !self.parts_done.contains(p))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UploadQueue {
    pub jobs: Vec<UploadJob>,
    next_id: u64,
    pub paused_all: bool,
    pub metered_pause: bool,
}

impl UploadQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enqueue(
        &mut self,
        file_id: FileId,
        name: String,
        total_bytes: u64,
        parts_total: u32,
        now_unix: i64,
    ) -> u64 {
        if let Some(existing) = self
            .jobs
            .iter()
            .find(|j| j.file_id == file_id && (!j.is_finished() || j.next_retry_unix.is_some()))
        {
            return existing.id;
        }
        self.next_id = self.next_id.saturating_add(1);
        let id = self.next_id;
        let job = UploadJob::new(id, file_id, name, total_bytes, parts_total, now_unix);
        self.jobs.push(job);
        id
    }

    fn job_mut(&mut self, id: u64) -> Option<&mut UploadJob> {
        self.jobs.iter_mut().find(|j| j.id == id)
    }

    pub fn job(&self, id: u64) -> Option<&UploadJob> {
        self.jobs.iter().find(|j| j.id == id)
    }

    pub fn next_ready(&self, now_unix: i64) -> Option<u64> {
        if self.paused_all || self.metered_pause {
            return None;
        }
        if self.jobs.iter().any(|j| j.state == JobState::Active) {
            return None;
        }
        self.jobs
            .iter()
            .find(|j| match j.state {
                JobState::Queued => true,
                JobState::WaitingRetry => j.next_retry_unix.is_none_or(|t| now_unix >= t),
                _ => false,
            })
            .map(|j| j.id)
    }

    pub fn mark_active(&mut self, id: u64) -> bool {
        match self.job_mut(id) {
            Some(job) if matches!(job.state, JobState::Queued | JobState::WaitingRetry) => {
                job.state = JobState::Active;
                job.next_retry_unix = None;
                true
            }
            _ => false,
        }
    }

    pub fn mark_part_done(&mut self, id: u64, part: u32) -> bool {
        match self.job_mut(id) {
            Some(job)
                if part < job.parts_total
                    && matches!(job.state, JobState::Active | JobState::Paused) =>
            {
                job.parts_done.insert(part);
                if job.parts_done.len() as u32 >= job.parts_total {
                    job.state = JobState::Done;
                    job.next_retry_unix = None;
                }
                true
            }
            _ => false,
        }
    }

    pub fn pause_job(&mut self, id: u64) -> bool {
        match self.job_mut(id) {
            Some(job)
                if matches!(
                    job.state,
                    JobState::Queued | JobState::Active | JobState::WaitingRetry
                ) =>
            {
                job.state = JobState::Paused;
                job.next_retry_unix = None;
                true
            }
            _ => false,
        }
    }

    pub fn resume_job(&mut self, id: u64) -> bool {
        match self.job_mut(id) {
            Some(job) if job.state == JobState::Paused => {
                job.state = JobState::Queued;
                true
            }
            _ => false,
        }
    }

    pub fn cancel_job(&mut self, id: u64) -> bool {
        match self.job_mut(id) {
            Some(job) if !job.is_finished() => {
                job.state = JobState::Cancelled;
                job.next_retry_unix = None;
                true
            }
            _ => false,
        }
    }

    pub fn mark_failed(&mut self, id: u64, now_unix: i64, error: String) -> bool {
        match self.job_mut(id) {
            Some(job)
                if matches!(
                    job.state,
                    JobState::Queued | JobState::Active | JobState::WaitingRetry
                ) =>
            {
                job.attempts = job.attempts.saturating_add(1);
                job.last_error = Some(capped_error(&error).to_string());
                if job.attempts > MAX_AUTO_RETRIES {
                    job.state = JobState::Failed;
                    job.next_retry_unix = None;
                } else {
                    let wait = (RETRY_BASE_SECS << (job.attempts - 1).min(20)).min(RETRY_MAX_SECS);
                    job.state = JobState::WaitingRetry;
                    job.next_retry_unix = Some(now_unix.saturating_add(wait));
                }
                true
            }
            _ => false,
        }
    }

    pub fn mark_finalize_failed(&mut self, id: u64, now_unix: i64, error: String) -> bool {
        match self.job_mut(id) {
            Some(job) if job.state == JobState::Done => {
                job.attempts = job.attempts.saturating_add(1);
                job.last_error = Some(capped_error(&error).to_string());
                if job.attempts > MAX_AUTO_RETRIES {
                    job.state = JobState::Failed;
                    job.next_retry_unix = None;
                } else {
                    let wait = (RETRY_BASE_SECS << (job.attempts - 1).min(20)).min(RETRY_MAX_SECS);
                    job.next_retry_unix = Some(now_unix.saturating_add(wait));
                }
                true
            }
            _ => false,
        }
    }

    pub fn retry_job(&mut self, id: u64) -> bool {
        match self.job_mut(id) {
            Some(job) if job.state == JobState::Failed => {
                job.state = JobState::Queued;
                job.attempts = 0;
                job.next_retry_unix = None;
                true
            }
            _ => false,
        }
    }

    pub fn recently_done(&self, limit: usize) -> Vec<&UploadJob> {
        let mut done: Vec<&UploadJob> = self
            .jobs
            .iter()
            .filter(|j| j.state == JobState::Done)
            .collect();
        done.sort_by_key(|j| std::cmp::Reverse(j.id));
        done.truncate(limit);
        done
    }

    pub fn has_unfinished_work(&self) -> bool {
        self.jobs.iter().any(|j| {
            matches!(
                j.state,
                JobState::Active | JobState::Queued | JobState::WaitingRetry
            ) || (j.state == JobState::Done && j.next_retry_unix.is_some())
        })
    }

    pub fn prune_finished(&mut self, keep_done: usize) {
        let mut done_ids: Vec<u64> = self
            .jobs
            .iter()
            .filter(|j| {
                j.is_finished() && (j.state != JobState::Done || j.next_retry_unix.is_none())
            })
            .map(|j| j.id)
            .collect();
        done_ids.sort_unstable();
        let remove_count = done_ids.len().saturating_sub(keep_done);
        let remove: BTreeSet<u64> = done_ids.into_iter().take(remove_count).collect();
        self.jobs.retain(|j| !remove.contains(&j.id));
    }

    // -----------------------------------------------------------------
    // -----------------------------------------------------------------

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(1u8); // version
        out.extend_from_slice(&self.next_id.to_be_bytes());
        out.push(self.paused_all as u8);
        out.extend_from_slice(&(self.jobs.len() as u32).to_be_bytes());
        for job in &self.jobs {
            out.extend_from_slice(&job.id.to_be_bytes());
            out.extend_from_slice(&job.file_id);
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&job.total_bytes.to_be_bytes());
            out.extend_from_slice(&job.parts_total.to_be_bytes());
            out.extend_from_slice(&(job.parts_done.len() as u32).to_be_bytes());
            for part in &job.parts_done {
                out.extend_from_slice(&part.to_be_bytes());
            }
            out.push(match job.state {
                JobState::Queued => 1,
                JobState::Active => 2,
                JobState::Paused => 3,
                JobState::WaitingRetry => 4,
                JobState::Done => 5,
                JobState::Failed => 6,
                JobState::Cancelled => 7,
            });
            out.extend_from_slice(&job.attempts.to_be_bytes());
            match job.next_retry_unix {
                Some(t) => {
                    out.push(1);
                    out.extend_from_slice(&t.to_be_bytes());
                }
                None => out.push(0),
            }
            out.extend_from_slice(&job.created_unix.to_be_bytes());
            match &job.last_error {
                Some(error) => {
                    let error = capped_error(error);
                    out.push(1);
                    out.extend_from_slice(&(error.len() as u32).to_be_bytes());
                    out.extend_from_slice(error.as_bytes());
                }
                None => out.push(0),
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        fn take<'a>(bytes: &'a [u8], pos: &mut usize, n: usize) -> Option<&'a [u8]> {
            let end = pos.checked_add(n)?;
            let slice = bytes.get(*pos..end)?;
            *pos += n;
            Some(slice)
        }
        if take(bytes, &mut pos, 1)?[0] != 1 {
            return None;
        }
        let next_id = u64::from_be_bytes(take(bytes, &mut pos, 8)?.try_into().ok()?);
        let paused_all = take(bytes, &mut pos, 1)?[0] != 0;
        let count = u32::from_be_bytes(take(bytes, &mut pos, 4)?.try_into().ok()?) as usize;
        if count > MAX_QUEUE_JOBS {
            return None;
        }
        let mut jobs = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let id = u64::from_be_bytes(take(bytes, &mut pos, 8)?.try_into().ok()?);
            let mut file_id = [0u8; 16];
            file_id.copy_from_slice(take(bytes, &mut pos, 16)?);
            let name_len = u32::from_be_bytes(take(bytes, &mut pos, 4)?.try_into().ok()?) as usize;
            if name_len > MAX_QUEUE_NAME_BYTES {
                return None;
            }
            let name = String::from_utf8(take(bytes, &mut pos, name_len)?.to_vec()).ok()?;
            let total_bytes = u64::from_be_bytes(take(bytes, &mut pos, 8)?.try_into().ok()?);
            let parts_total = u32::from_be_bytes(take(bytes, &mut pos, 4)?.try_into().ok()?);
            if parts_total > MAX_QUEUE_PARTS {
                return None;
            }
            let done_count =
                u32::from_be_bytes(take(bytes, &mut pos, 4)?.try_into().ok()?) as usize;
            if done_count > parts_total as usize {
                return None;
            }
            let mut parts_done = BTreeSet::new();
            for _ in 0..done_count {
                let part = u32::from_be_bytes(take(bytes, &mut pos, 4)?.try_into().ok()?);
                if part >= parts_total {
                    return None;
                }
                parts_done.insert(part);
            }
            let state = match take(bytes, &mut pos, 1)?[0] {
                1 => JobState::Queued,
                2 => JobState::Queued,
                3 => JobState::Paused,
                4 => JobState::WaitingRetry,
                5 => JobState::Done,
                6 => JobState::Failed,
                7 => JobState::Cancelled,
                _ => return None,
            };
            let attempts = u32::from_be_bytes(take(bytes, &mut pos, 4)?.try_into().ok()?);
            let next_retry_unix = match take(bytes, &mut pos, 1)?[0] {
                0 => None,
                1 => Some(i64::from_be_bytes(
                    take(bytes, &mut pos, 8)?.try_into().ok()?,
                )),
                _ => return None,
            };
            let created_unix = i64::from_be_bytes(take(bytes, &mut pos, 8)?.try_into().ok()?);
            let last_error = match take(bytes, &mut pos, 1)?[0] {
                0 => None,
                1 => {
                    let len =
                        u32::from_be_bytes(take(bytes, &mut pos, 4)?.try_into().ok()?) as usize;
                    if len > MAX_QUEUE_ERROR_BYTES {
                        return None;
                    }
                    Some(String::from_utf8(take(bytes, &mut pos, len)?.to_vec()).ok()?)
                }
                _ => return None,
            };
            jobs.push(UploadJob {
                id,
                file_id,
                name,
                total_bytes,
                parts_total,
                parts_done,
                state,
                attempts,
                next_retry_unix,
                created_unix,
                last_error,
            });
        }
        if pos != bytes.len() {
            return None;
        }
        let mut seen_ids = BTreeSet::new();
        let mut seen_unfinished_files = BTreeSet::new();
        let mut max_id = 0u64;
        for job in &mut jobs {
            if job.id == 0 || !seen_ids.insert(job.id) {
                return None;
            }
            if (!job.is_finished() || job.next_retry_unix.is_some())
                && !seen_unfinished_files.insert(job.file_id)
            {
                return None;
            }
            max_id = max_id.max(job.id);
            if job.attempts > MAX_AUTO_RETRIES + 1 {
                job.attempts = MAX_AUTO_RETRIES + 1;
            }
            if job.attempts > MAX_AUTO_RETRIES
                && matches!(
                    job.state,
                    JobState::Queued | JobState::WaitingRetry | JobState::Done
                )
            {
                job.state = JobState::Failed;
                job.next_retry_unix = None;
            }
            if job.state == JobState::WaitingRetry && job.next_retry_unix.is_none() {
                job.state = JobState::Queued;
            }
            if let Some(retry) = job.next_retry_unix {
                let cap = job.created_unix.saturating_add(7 * 86_400);
                if retry > cap {
                    job.next_retry_unix = Some(cap);
                }
            }
            if job.parts_total > 0
                && job.parts_done.len() as u32 >= job.parts_total
                && !job.is_finished()
                && job.state != JobState::Failed
            {
                job.state = JobState::Done;
                job.next_retry_unix = None;
            }
            if job.state == JobState::Done
                && (job.parts_total == 0 || (job.parts_done.len() as u32) < job.parts_total)
            {
                job.state = JobState::Queued;
                job.next_retry_unix = None;
            }
        }
        let mut unfinished = BTreeSet::new();
        for job in &jobs {
            if (!job.is_finished() || job.next_retry_unix.is_some())
                && !unfinished.insert(job.file_id)
            {
                return None;
            }
        }
        let next_id = next_id.max(max_id);
        Some(Self {
            jobs,
            next_id,
            paused_all,
            metered_pause: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn queue_with_two() -> (UploadQueue, u64, u64) {
        let mut queue = UploadQueue::new();
        let a = queue.enqueue([1; 16], "a.mp4".into(), 1000, 4, 100);
        let b = queue.enqueue([2; 16], "b.jpg".into(), 200, 1, 101);
        (queue, a, b)
    }

    #[test]
    fn enqueue_duplicate_file_returns_existing_job() {
        let (mut queue, a, _) = queue_with_two();
        let again = queue.enqueue([1; 16], "a.mp4".into(), 1000, 4, 200);
        assert_eq!(again, a);
        assert_eq!(queue.jobs.len(), 2);
    }

    #[test]
    fn one_active_at_a_time_and_progress_by_parts() {
        let (mut queue, a, b) = queue_with_two();
        assert_eq!(queue.next_ready(100), Some(a));
        assert!(queue.mark_active(a));
        assert_eq!(queue.next_ready(100), None);
        assert!(queue.mark_part_done(a, 0));
        assert!(queue.mark_part_done(a, 2));
        assert_eq!(queue.job(a).unwrap().progress_percent(), 50);
        assert_eq!(queue.job(a).unwrap().next_part(), Some(1));
        assert!(!queue.mark_part_done(a, 9));
        assert!(queue.mark_part_done(a, 1));
        assert!(queue.mark_part_done(a, 3));
        assert_eq!(queue.job(a).unwrap().state, JobState::Done);
        assert_eq!(queue.next_ready(100), Some(b));
        assert_eq!(queue.recently_done(3).len(), 1);
    }

    #[test]
    fn mark_part_done_only_accepts_active_or_paused_jobs() {
        let mut queue = UploadQueue::new();
        let queued = queue.enqueue([1; 16], "q.bin".into(), 10, 1, 0);
        assert!(!queue.mark_part_done(queued, 0));
        assert_eq!(queue.job(queued).unwrap().state, JobState::Queued);
        assert!(queue.job(queued).unwrap().parts_done.is_empty());

        let waiting = queue.enqueue([2; 16], "w.bin".into(), 10, 1, 0);
        assert!(queue.mark_active(waiting));
        assert!(queue.mark_failed(waiting, 0, "fail".into()));
        assert_eq!(queue.job(waiting).unwrap().state, JobState::WaitingRetry);
        assert!(!queue.mark_part_done(waiting, 0));
        assert_eq!(queue.job(waiting).unwrap().state, JobState::WaitingRetry);
        assert!(queue.job(waiting).unwrap().parts_done.is_empty());

        let failed = queue.enqueue([3; 16], "f.bin".into(), 10, 1, 0);
        assert!(queue.mark_active(failed));
        for i in 0..=MAX_AUTO_RETRIES {
            assert!(queue.mark_failed(failed, i as i64 * 10_000, "fail".into()));
            if queue.job(failed).unwrap().state == JobState::WaitingRetry {
                assert!(queue.mark_active(failed));
            }
        }
        assert_eq!(queue.job(failed).unwrap().state, JobState::Failed);
        assert!(!queue.mark_part_done(failed, 0));
        assert_eq!(queue.job(failed).unwrap().state, JobState::Failed);
        assert!(queue.job(failed).unwrap().parts_done.is_empty());

        let cancelled = queue.enqueue([4; 16], "c.bin".into(), 10, 1, 0);
        assert!(queue.cancel_job(cancelled));
        assert!(!queue.mark_part_done(cancelled, 0));
        assert_eq!(queue.job(cancelled).unwrap().state, JobState::Cancelled);
        let done = queue.enqueue([5; 16], "d.bin".into(), 10, 1, 0);
        assert!(queue.mark_active(done));
        assert!(queue.mark_part_done(done, 0));
        assert_eq!(queue.job(done).unwrap().state, JobState::Done);
        assert!(!queue.mark_part_done(done, 0));

        let paused = queue.enqueue([6; 16], "p.bin".into(), 10, 1, 0);
        assert!(queue.mark_active(paused));
        assert!(queue.pause_job(paused));
        assert!(queue.mark_part_done(paused, 0));
        assert_eq!(queue.job(paused).unwrap().state, JobState::Done);
    }

    #[test]
    fn pause_resume_and_global_and_metered_pause() {
        let (mut queue, a, _) = queue_with_two();
        assert!(queue.pause_job(a));
        assert_eq!(queue.next_ready(100), Some(2));
        assert!(queue.resume_job(a));
        queue.paused_all = true;
        assert_eq!(queue.next_ready(100), None);
        queue.paused_all = false;
        queue.metered_pause = true;
        assert_eq!(queue.next_ready(100), None);
        queue.metered_pause = false;
        assert_eq!(queue.next_ready(100), Some(a));
        assert!(queue.has_unfinished_work());
    }

    #[test]
    fn failure_backs_off_then_gives_up_and_manual_retry() {
        let (mut queue, a, _) = queue_with_two();
        assert!(queue.mark_active(a));
        assert!(queue.mark_failed(a, 1000, "internet নেই".into()));
        let job = queue.job(a).unwrap();
        assert_eq!(job.state, JobState::WaitingRetry);
        assert_eq!(job.next_retry_unix, Some(1000 + RETRY_BASE_SECS));
        assert_eq!(queue.next_ready(1002), Some(2));
        queue.cancel_job(2);
        assert_eq!(queue.next_ready(1002), None);
        assert_eq!(queue.next_ready(1005), Some(a));

        let mut now = 2000;
        for _ in 0..MAX_AUTO_RETRIES {
            assert!(queue.mark_active(a) || queue.job(a).unwrap().state == JobState::WaitingRetry);
            assert!(queue.mark_failed(a, now, "আবার fail".into()));
            now += RETRY_MAX_SECS;
        }
        assert_eq!(queue.job(a).unwrap().state, JobState::Failed);
        assert_eq!(queue.next_ready(now), None);

        assert!(!queue.mark_part_done(a, 0));
        assert!(queue.retry_job(a));
        assert!(queue.mark_active(a));
        assert!(queue.mark_part_done(a, 0));
        assert_eq!(queue.job(a).unwrap().attempts, 0);
        assert_eq!(queue.job(a).unwrap().next_part(), Some(1));
    }

    #[test]
    fn half_done_work_survives_encode_decode() {
        let (mut queue, a, b) = queue_with_two();
        queue.mark_active(a);
        queue.mark_part_done(a, 0);
        queue.mark_part_done(a, 1);
        queue.pause_job(b);
        let restored = UploadQueue::decode(&queue.encode()).unwrap();
        assert_eq!(restored.job(a).unwrap().state, JobState::Queued);
        assert_eq!(restored.job(a).unwrap().parts_done.len(), 2);
        assert_eq!(restored.job(a).unwrap().next_part(), Some(2));
        assert_eq!(restored.job(b).unwrap().state, JobState::Paused);
        assert_eq!(restored.next_ready(500), Some(a));
        let mut empty = UploadQueue::new();
        let empty_id = empty.enqueue([9; 16], "empty".into(), 0, 0, 100);
        // A queued zero-part job is not auto-completed on
        // decode: its manifest still has to be published.
        let restored_queued = UploadQueue::decode(&empty.encode()).unwrap();
        assert_eq!(
            restored_queued.job(empty_id).unwrap().state,
            JobState::Queued
        );
        assert_eq!(restored_queued.next_ready(500), Some(empty_id));
        empty.jobs[0].state = JobState::Done;
        let restored_empty = UploadQueue::decode(&empty.encode()).unwrap();
        assert_eq!(
            restored_empty.job(empty_id).unwrap().state,
            JobState::Queued
        );
        assert_eq!(UploadQueue::decode(&[1, 2, 3]), None);
        assert_eq!(UploadQueue::decode(&[]), None);
    }

    #[test]
    fn decode_rejects_unbounded_counts_and_lengths() {
        let (queue, _, _) = queue_with_two();
        let encoded = queue.encode();
        let mut bad = encoded.clone();
        bad[10..14].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(UploadQueue::decode(&bad), None);
        // offset: header 14 + id 8 + file_id 16).
        let mut bad = encoded.clone();
        bad[38..42].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(UploadQueue::decode(&bad), None);
        let mut bad = encoded;
        bad[50..54].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(UploadQueue::decode(&bad), None);
    }

    #[test]
    fn huge_last_error_is_capped_on_encode() {
        let (mut queue, a, _) = queue_with_two();
        queue.jobs[0].last_error = Some("ভুল".repeat(20_000));
        let restored = UploadQueue::decode(&queue.encode()).unwrap();
        let error = restored.job(a).unwrap().last_error.as_ref().unwrap();
        assert!(error.len() <= MAX_QUEUE_ERROR_BYTES);
        assert!(!error.is_empty());
        let mut queue = UploadQueue::new();
        let id = queue.enqueue([1; 16], "a.bin".into(), 10, 2, 0);
        queue.mark_active(id);
        queue.mark_failed(id, 0, "x".repeat(100_000));
        assert!(queue.job(id).unwrap().last_error.as_ref().unwrap().len() <= MAX_QUEUE_ERROR_BYTES);
        assert!(UploadQueue::decode(&queue.encode()).is_some());
    }

    #[test]
    fn decode_rejects_finalize_pending_duplicate_for_same_file() {
        let mut queue = UploadQueue::new();
        let done = queue.enqueue([1; 16], "a.bin".into(), 10, 1, 0);
        assert!(queue.mark_active(done));
        assert!(queue.mark_part_done(done, 0));
        assert!(queue.mark_finalize_failed(done, 0, "finalize".into()));
        let mut other = UploadJob::new(99, [1; 16], "a.bin".into(), 10, 1, 0);
        other.state = JobState::Queued;
        queue.jobs.push(other);
        assert_eq!(UploadQueue::decode(&queue.encode()), None);
    }

    #[test]
    fn failed_job_is_not_duplicated_by_enqueue() {
        let mut queue = UploadQueue::new();
        let id = queue.enqueue([1; 16], "a.bin".into(), 10, 2, 0);
        queue.mark_active(id);
        for i in 0..=MAX_AUTO_RETRIES {
            queue.mark_failed(id, i as i64 * 10_000, "fail".into());
            if queue.job(id).unwrap().state == JobState::WaitingRetry {
                queue.mark_active(id);
            }
        }
        assert_eq!(queue.job(id).unwrap().state, JobState::Failed);
        assert_eq!(queue.enqueue([1; 16], "a.bin".into(), 10, 2, 99), id);
        assert_eq!(queue.jobs.len(), 1);
        assert!(queue.retry_job(id));
    }

    #[test]
    fn prune_keeps_recent_done_only() {
        let mut queue = UploadQueue::new();
        for i in 0..5u8 {
            let id = queue.enqueue([i; 16], format!("f{i}"), 10, 1, 0);
            queue.mark_active(id);
            queue.mark_part_done(id, 0);
        }
        let pending = queue.enqueue([9; 16], "pending".into(), 10, 2, 0);
        queue.prune_finished(2);
        assert_eq!(queue.recently_done(10).len(), 2);
        assert!(queue.job(pending).is_some());
    }
}
