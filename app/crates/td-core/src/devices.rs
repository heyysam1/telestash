//! Device নিয়ন্ত্রণের নিয়ম।
//!
//! PLAN.md: একই drive একাধিক device থেকে চলবে। Revoke অবশ্যই
//! থাকবে, তার সাথে block, সাময়িক pause, শুধু পড়ার mode, device
//! অনুযায়ী গতি আর মাসের সীমা, নতুন device এলে খবর, অনেকদিন না
//! চললে session নিজে থেকে বাতিল, নাম বদলানো, কোন folder দেখতে
//! পারবে তা বেঁধে দেওয়া। Recovery Codes folder default এ কোনো
//! device এই দেখা যাবে না, আলাদা অনুমতি দিলে তবেই।
//!
//! এখানে শুধু সিদ্ধান্ত: কোন device কী করতে পারবে, পারবে না কেন।
//! Session বাতিল করা, notification পাঠানো এসব td-app করবে এই
//! সিদ্ধান্ত দেখে।

use std::collections::{BTreeMap, BTreeSet};

use crate::activity::{date_of, device_month_bytes, LogEntry, TzOffset};
use crate::index::{DeviceId, FolderId};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceState {
    Active,
    /// Session বাতিল, আবার ঢুকতে passphrase লাগবে।
    Revoked,
    /// স্থায়ী আটক, passphrase দিলেও ঢুকতে পারবে না যতক্ষণ
    /// block না তোলা হয়।
    Blocked,
    /// সাময়িক থামানো, access আছে কিন্তু এখন কাজ নয়।
    Paused,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRecord {
    pub id: DeviceId,
    pub name: String,
    pub first_seen_unix: i64,
    pub last_active_unix: i64,
    pub state: DeviceState,
    /// শুধু পড়া যাবে: দেখা আর নামানো, upload/delete/বদল নয়।
    pub read_only: bool,
    pub upload_limit_bytes_per_sec: Option<u64>,
    pub download_limit_bytes_per_sec: Option<u64>,
    /// মাসে সর্বোচ্চ কত byte ওঠাতে+নামাতে পারবে।
    pub monthly_limit_bytes: Option<u64>,
    /// None মানে সব folder (Recovery Codes বাদে, ওটা আলাদা
    /// অনুমতি)। Some হলে শুধু ওই folder গুলো।
    pub allowed_folders: Option<BTreeSet<FolderId>>,
    /// Recovery Codes folder দেখার আলাদা অনুমতি, default বন্ধ।
    pub recovery_codes_allowed: bool,
}

impl DeviceRecord {
    fn new(id: DeviceId, name: String, now_unix: i64) -> Self {
        Self {
            id,
            name,
            first_seen_unix: now_unix,
            last_active_unix: now_unix,
            state: DeviceState::Active,
            read_only: false,
            upload_limit_bytes_per_sec: None,
            download_limit_bytes_per_sec: None,
            monthly_limit_bytes: None,
            allowed_folders: None,
            recovery_codes_allowed: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceAction {
    /// File/folder দেখা।
    View,
    Download,
    Upload,
    /// Delete, rename, move, বদলানো।
    Modify,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenyReason {
    UnknownDevice,
    Revoked,
    Blocked,
    Paused,
    ReadOnly,
    FolderNotAllowed,
    RecoveryCodesHidden,
    /// মালিকের কাজ (recovery code, passphrase) সীমাবদ্ধ
    /// device করতে পারবে না।
    OwnerOnly,
    MonthlyLimitReached,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(DenyReason),
}

impl Decision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Decision::Allow)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceRegistry {
    pub devices: BTreeMap<DeviceId, DeviceRecord>,
    /// Recovery Codes folder এর পরিচয়, চেনা থাকলে।
    pub recovery_folder_id: Option<FolderId>,
    /// সরিয়ে দেওয়া device এর চিহ্ন। এটা না থাকলে সরানো device
    /// আবার এলে নতুন device বলে ঢুকে যেত। Passphrase দিয়ে
    /// আবার যোগ দিলে চিহ্ন সরে।
    pub removed: BTreeSet<DeviceId>,
}

impl DeviceState {
    pub fn code(self) -> u8 {
        match self {
            DeviceState::Active => 0,
            DeviceState::Revoked => 1,
            DeviceState::Blocked => 2,
            DeviceState::Paused => 3,
        }
    }
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(DeviceState::Active),
            1 => Some(DeviceState::Revoked),
            2 => Some(DeviceState::Blocked),
            3 => Some(DeviceState::Paused),
            _ => None,
        }
    }
}

impl DeviceRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Device যুক্ত হওয়া। নতুন হলে true ফেরে, তখন অন্য device
    /// গুলোতে খবর পাঠাতে হবে। আগে থেকে থাকলে শেষ সক্রিয় সময়
    /// হালনাগাদ হয়। Blocked device আবার এলে state বদলায় না।
    /// সরানো device এর চিহ্ন তোলা, শুধু passphrase দিয়ে আবার
    /// যোগ দেওয়ার প্রমাণ থাকলেই caller ডাকবে। সাধারণ
    /// register চিহ্ন মোছে না, নইলে সরানো device নিজে এলেই
    /// নতুন বলে ঢুকে যেত।
    pub fn allow_rejoin(&mut self, id: &DeviceId) {
        self.removed.remove(id);
    }

    pub fn register(&mut self, id: DeviceId, name: String, now_unix: i64) -> bool {
        if self.removed.contains(&id) && !self.devices.contains_key(&id) {
            return false;
        }
        match self.devices.get_mut(&id) {
            Some(device) => {
                device.last_active_unix = now_unix;
                false
            }
            None => {
                self.devices
                    .insert(id, DeviceRecord::new(id, name, now_unix));
                true
            }
        }
    }

    /// Device সরিয়ে দেওয়া, চিহ্ন সহ।
    pub fn remove(&mut self, id: &DeviceId) -> bool {
        self.removed.insert(*id);
        self.devices.remove(id).is_some()
    }

    pub fn touch(&mut self, id: &DeviceId, now_unix: i64) {
        if let Some(device) = self.devices.get_mut(id) {
            device.last_active_unix = now_unix;
        }
    }

    pub fn rename(&mut self, id: &DeviceId, name: String) -> bool {
        match self.devices.get_mut(id) {
            Some(device) => {
                device.name = name;
                true
            }
            None => false,
        }
    }

    /// Revoke: session বাতিল। আবার ঢুকতে passphrase লাগবে, তখন
    /// `reactivate` দিয়ে Active হবে। Blocked device revoke করা
    /// যাবে না, ওটা আরও কড়া অবস্থা।
    pub fn revoke(&mut self, id: &DeviceId) -> bool {
        match self.devices.get_mut(id) {
            Some(device) if device.state != DeviceState::Blocked => {
                device.state = DeviceState::Revoked;
                true
            }
            _ => false,
        }
    }

    pub fn block(&mut self, id: &DeviceId) -> bool {
        match self.devices.get_mut(id) {
            Some(device) => {
                device.state = DeviceState::Blocked;
                true
            }
            None => false,
        }
    }

    pub fn unblock(&mut self, id: &DeviceId) -> bool {
        match self.devices.get_mut(id) {
            Some(device) if device.state == DeviceState::Blocked => {
                // Block তোলার পরও সরাসরি ঢোকা নয়, passphrase দিয়ে
                // আবার সক্রিয় হতে হবে।
                device.state = DeviceState::Revoked;
                true
            }
            _ => false,
        }
    }

    pub fn pause(&mut self, id: &DeviceId) -> bool {
        match self.devices.get_mut(id) {
            Some(device) if device.state == DeviceState::Active => {
                device.state = DeviceState::Paused;
                true
            }
            _ => false,
        }
    }

    pub fn resume(&mut self, id: &DeviceId) -> bool {
        match self.devices.get_mut(id) {
            Some(device) if device.state == DeviceState::Paused => {
                device.state = DeviceState::Active;
                true
            }
            _ => false,
        }
    }

    /// Passphrase দিয়ে আবার ঢোকার পর সক্রিয় করা। Blocked হলে
    /// হবে না, আগে block তুলতে হবে।
    pub fn reactivate(&mut self, id: &DeviceId, now_unix: i64) -> bool {
        match self.devices.get_mut(id) {
            Some(device) if device.state == DeviceState::Revoked => {
                device.state = DeviceState::Active;
                device.last_active_unix = now_unix;
                true
            }
            _ => false,
        }
    }

    /// অনেকদিন সক্রিয় না থাকা device এর session নিজে থেকে বাতিল।
    /// যাদের বাতিল হলো তাদের তালিকা ফেরে, খবর দেওয়ার জন্য।
    pub fn expire_idle(&mut self, now_unix: i64, max_idle_secs: i64) -> Vec<DeviceId> {
        let mut expired = Vec::new();
        for device in self.devices.values_mut() {
            if device.state == DeviceState::Active
                && max_idle_secs >= 0
                && now_unix.saturating_sub(device.last_active_unix) >= max_idle_secs
            {
                device.state = DeviceState::Revoked;
                expired.push(device.id);
            }
        }
        expired
    }

    /// Folder টা এই device দেখতে পারবে কিনা। Recovery Codes
    /// folder আলাদা অনুমতি ছাড়া কেউই দেখবে না, allowed তালিকায়
    /// থাকলেও নয়।
    pub fn can_see_folder(&self, id: &DeviceId, folder: &FolderId) -> Decision {
        let Some(device) = self.devices.get(id) else {
            return Decision::Deny(DenyReason::UnknownDevice);
        };
        // Revoked/blocked/paused device folder এর নামও দেখবে না।
        match device.state {
            DeviceState::Revoked => return Decision::Deny(DenyReason::Revoked),
            DeviceState::Blocked => return Decision::Deny(DenyReason::Blocked),
            DeviceState::Paused => return Decision::Deny(DenyReason::Paused),
            DeviceState::Active => {}
        }
        if self.recovery_folder_id.as_ref() == Some(folder) && !device.recovery_codes_allowed {
            return Decision::Deny(DenyReason::RecoveryCodesHidden);
        }
        if let Some(allowed) = &device.allowed_folders {
            if !allowed.contains(folder) {
                return Decision::Deny(DenyReason::FolderNotAllowed);
            }
        }
        Decision::Allow
    }

    /// মূল সিদ্ধান্ত: এই device এই কাজটা এখন করতে পারবে কিনা।
    /// `folder` থাকলে folder এর অনুমতিও যাচাই হয়। মাসের সীমা
    /// upload/download এর ক্ষেত্রে log থেকে হিসাব করে দেখা হয়।
    pub fn authorize(
        &self,
        id: &DeviceId,
        action: DeviceAction,
        folder: Option<&FolderId>,
        entries: &[LogEntry],
        now_unix: i64,
        tz_offset: TzOffset,
    ) -> Decision {
        self.authorize_transfer(id, action, folder, entries, now_unix, tz_offset, 0)
    }

    /// Transfer এর মাপসহ সিদ্ধান্ত: মাসের সীমা শুধু আগের
    /// হিসাব নয়, এই transfer যোগ করলেই সীমা পেরোলে বাতিল।
    /// নইলে সীমার ঠিক নিচে থেকে একটা বিশাল file পুরোটা
    /// উঠে/নেমে সীমা অর্থহীন হয়ে যেত।
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_transfer(
        &self,
        id: &DeviceId,
        action: DeviceAction,
        folder: Option<&FolderId>,
        entries: &[LogEntry],
        now_unix: i64,
        tz_offset: TzOffset,
        transfer_bytes: u64,
    ) -> Decision {
        let Some(device) = self.devices.get(id) else {
            return Decision::Deny(DenyReason::UnknownDevice);
        };
        match device.state {
            DeviceState::Revoked => return Decision::Deny(DenyReason::Revoked),
            DeviceState::Blocked => return Decision::Deny(DenyReason::Blocked),
            DeviceState::Paused => return Decision::Deny(DenyReason::Paused),
            DeviceState::Active => {}
        }
        if device.read_only && matches!(action, DeviceAction::Upload | DeviceAction::Modify) {
            return Decision::Deny(DenyReason::ReadOnly);
        }
        if let Some(folder) = folder {
            let seen = self.can_see_folder(id, folder);
            if !seen.is_allowed() {
                return seen;
            }
        }
        if let Some(limit) = device.monthly_limit_bytes {
            if matches!(action, DeviceAction::Upload | DeviceAction::Download) {
                let today = date_of(now_unix, tz_offset(now_unix));
                let (up, down) =
                    device_month_bytes(entries, id, today.year, today.month, tz_offset);
                if up.saturating_add(down) >= limit
                    || up.saturating_add(down).saturating_add(transfer_bytes) > limit
                {
                    return Decision::Deny(DenyReason::MonthlyLimitReached);
                }
            }
        }
        Decision::Allow
    }

    /// মালিকের কাজের অনুমতি: recovery code যোগ, passphrase
    /// বদল/reset। Folder সীমাবদ্ধ বা read-only device এগুলো
    /// করতে পারবে না, নইলে সীমাবদ্ধ device নিজের recovery
    /// code বানিয়ে পুরো drive এর মালিক হয়ে যেত, বা
    /// passphrase বদলে মালিককেই lock করে দিত। শুধু
    /// অনিয়ন্ত্রিত (সব folder, read-only নয়) সক্রিয় device।
    pub fn authorize_owner(&self, id: &DeviceId) -> Decision {
        let Some(device) = self.devices.get(id) else {
            return Decision::Deny(DenyReason::UnknownDevice);
        };
        match device.state {
            DeviceState::Revoked => return Decision::Deny(DenyReason::Revoked),
            DeviceState::Blocked => return Decision::Deny(DenyReason::Blocked),
            DeviceState::Paused => return Decision::Deny(DenyReason::Paused),
            DeviceState::Active => {}
        }
        if device.read_only || device.allowed_folders.is_some() {
            return Decision::Deny(DenyReason::OwnerOnly);
        }
        Decision::Allow
    }

    /// গতির সীমা (byte/second), না থাকলে None মানে সীমা নেই।
    pub fn speed_limit(&self, id: &DeviceId, upload: bool) -> Option<u64> {
        self.devices.get(id).and_then(|device| {
            if upload {
                device.upload_limit_bytes_per_sec
            } else {
                device.download_limit_bytes_per_sec
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activity::LogKind;

    const NOW: i64 = 1_800_000_000; // 2027-01-15 এর কাছাকাছি
    const DHAKA: i64 = 6 * 3600;

    fn registry() -> DeviceRegistry {
        let mut registry = DeviceRegistry::new();
        registry.recovery_folder_id = Some([7; 16]);
        assert!(registry.register([1; 16], "This PC".into(), NOW));
        assert!(registry.register([2; 16], "Phone".into(), NOW));
        registry
    }

    fn allow(registry: &DeviceRegistry, id: u8, action: DeviceAction) -> Decision {
        registry.authorize(&[id; 16], action, None, &[], NOW, &|_| DHAKA)
    }

    #[test]
    fn new_device_is_reported_once() {
        let mut registry = registry();
        assert!(!registry.register([1; 16], "This PC".into(), NOW + 10));
        assert_eq!(registry.devices[&[1; 16]].last_active_unix, NOW + 10);
        assert!(registry.register([3; 16], "Tablet".into(), NOW));
        assert_eq!(
            allow(&registry, 9, DeviceAction::View),
            Decision::Deny(DenyReason::UnknownDevice)
        );
    }

    #[test]
    fn revoke_block_pause_and_reactivate() {
        let mut registry = registry();
        assert!(registry.revoke(&[1; 16]));
        assert_eq!(
            allow(&registry, 1, DeviceAction::View),
            Decision::Deny(DenyReason::Revoked)
        );
        assert!(registry.reactivate(&[1; 16], NOW));
        assert!(allow(&registry, 1, DeviceAction::Upload).is_allowed());

        assert!(registry.block(&[1; 16]));
        assert_eq!(
            allow(&registry, 1, DeviceAction::View),
            Decision::Deny(DenyReason::Blocked)
        );
        // Blocked অবস্থায় passphrase দিয়েও ঢোকা নয়।
        assert!(!registry.reactivate(&[1; 16], NOW));
        assert!(registry.unblock(&[1; 16]));
        assert_eq!(
            allow(&registry, 1, DeviceAction::View),
            Decision::Deny(DenyReason::Revoked)
        );
        assert!(registry.reactivate(&[1; 16], NOW));

        assert!(registry.pause(&[2; 16]));
        assert_eq!(
            allow(&registry, 2, DeviceAction::Download),
            Decision::Deny(DenyReason::Paused)
        );
        assert!(registry.resume(&[2; 16]));
        assert!(allow(&registry, 2, DeviceAction::Download).is_allowed());
    }

    #[test]
    fn read_only_can_view_and_download_only() {
        let mut registry = registry();
        registry.devices.get_mut(&[2; 16]).unwrap().read_only = true;
        assert!(allow(&registry, 2, DeviceAction::View).is_allowed());
        assert!(allow(&registry, 2, DeviceAction::Download).is_allowed());
        assert_eq!(
            allow(&registry, 2, DeviceAction::Upload),
            Decision::Deny(DenyReason::ReadOnly)
        );
        assert_eq!(
            allow(&registry, 2, DeviceAction::Modify),
            Decision::Deny(DenyReason::ReadOnly)
        );
    }

    #[test]
    fn recovery_codes_folder_hidden_by_default() {
        let mut registry = registry();
        let recovery = [7; 16];
        let normal = [8; 16];
        assert_eq!(
            registry.can_see_folder(&[1; 16], &recovery),
            Decision::Deny(DenyReason::RecoveryCodesHidden)
        );
        assert!(registry.can_see_folder(&[1; 16], &normal).is_allowed());
        // Allowed তালিকায় রাখলেও আলাদা অনুমতি ছাড়া নয়।
        registry.devices.get_mut(&[1; 16]).unwrap().allowed_folders =
            Some([recovery, normal].into_iter().collect());
        assert_eq!(
            registry.can_see_folder(&[1; 16], &recovery),
            Decision::Deny(DenyReason::RecoveryCodesHidden)
        );
        registry
            .devices
            .get_mut(&[1; 16])
            .unwrap()
            .recovery_codes_allowed = true;
        assert!(registry.can_see_folder(&[1; 16], &recovery).is_allowed());
        // তালিকার বাইরের folder নয়।
        assert_eq!(
            registry.can_see_folder(&[1; 16], &[9; 16]),
            Decision::Deny(DenyReason::FolderNotAllowed)
        );
    }

    #[test]
    fn owner_actions_need_unrestricted_device() {
        let mut registry = registry();
        assert!(registry.authorize_owner(&[1; 16]).is_allowed());
        // Folder সীমাবদ্ধ device মালিকের কাজ পারবে না, যদিও
        // সাধারণ Modify (folder ছাড়া) পেরিয়ে যেত।
        registry.devices.get_mut(&[1; 16]).unwrap().allowed_folders =
            Some([[8; 16]].into_iter().collect());
        assert!(allow(&registry, 1, DeviceAction::Modify).is_allowed());
        assert_eq!(
            registry.authorize_owner(&[1; 16]),
            Decision::Deny(DenyReason::OwnerOnly)
        );
        // Read-only ও নয়।
        registry.devices.get_mut(&[2; 16]).unwrap().read_only = true;
        assert_eq!(
            registry.authorize_owner(&[2; 16]),
            Decision::Deny(DenyReason::OwnerOnly)
        );
        assert_eq!(
            registry.authorize_owner(&[9; 16]),
            Decision::Deny(DenyReason::UnknownDevice)
        );
    }

    #[test]
    fn monthly_limit_and_speed_limit() {
        let mut registry = registry();
        let device = registry.devices.get_mut(&[2; 16]).unwrap();
        device.monthly_limit_bytes = Some(1000);
        device.upload_limit_bytes_per_sec = Some(500_000);
        assert_eq!(registry.speed_limit(&[2; 16], true), Some(500_000));
        assert_eq!(registry.speed_limit(&[2; 16], false), None);

        let entries = vec![LogEntry {
            at_unix: NOW,
            device_id: [2; 16],
            kind: LogKind::Upload,
            file_id: None,
            name: None,
            bytes: 1000,
            success: true,
        }];
        assert_eq!(
            registry.authorize(&[2; 16], DeviceAction::Upload, None, &entries, NOW, &|_| {
                DHAKA
            }),
            Decision::Deny(DenyReason::MonthlyLimitReached)
        );
        // আসন্ন transfer এর মাপও হিসাব: 1000 সীমায় 1001
        // byte এর একটা transfer আগের হিসাব শূন্য হলেও নয়।
        assert_eq!(
            registry.authorize_transfer(
                &[2; 16],
                DeviceAction::Upload,
                None,
                &[],
                NOW,
                &|_| DHAKA,
                1001
            ),
            Decision::Deny(DenyReason::MonthlyLimitReached)
        );
        assert!(registry
            .authorize_transfer(
                &[2; 16],
                DeviceAction::Upload,
                None,
                &[],
                NOW,
                &|_| DHAKA,
                1000
            )
            .is_allowed());
        // দেখা তখনো যাবে, সীমা শুধু ওঠানামায়।
        assert!(registry
            .authorize(&[2; 16], DeviceAction::View, None, &entries, NOW, &|_| {
                DHAKA
            })
            .is_allowed());
    }

    #[test]
    fn removed_device_does_not_resurrect_on_register() {
        let mut registry = registry();
        assert!(registry.remove(&[2; 16]));
        // নিজে থেকে এলে নতুন device বলে ঢুকবে না।
        assert!(!registry.register([2; 16], "Phone".into(), NOW + 10));
        assert!(!registry.devices.contains_key(&[2; 16]));
        assert_eq!(
            allow(&registry, 2, DeviceAction::View),
            Decision::Deny(DenyReason::UnknownDevice)
        );
        // Passphrase দিয়ে ফেরার অনুমতি পেলে তবেই।
        registry.allow_rejoin(&[2; 16]);
        assert!(registry.register([2; 16], "Phone".into(), NOW + 20));
    }

    #[test]
    fn idle_devices_expire_and_rename_works() {
        let mut registry = registry();
        registry.touch(&[1; 16], NOW + 100);
        let expired = registry.expire_idle(NOW + 100, 50);
        assert_eq!(expired, vec![[2; 16]]);
        assert_eq!(registry.devices[&[2; 16]].state, DeviceState::Revoked);
        assert!(registry.rename(&[2; 16], "Old Phone".into()));
        assert_eq!(registry.devices[&[2; 16]].name, "Old Phone");
        assert!(!registry.rename(&[9; 16], "x".into()));
    }
}
