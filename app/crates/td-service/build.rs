// Delay-load the WinFsp DLL so a missing DLL is caught at
// winfsp_init with a clear error instead of crashing the
// service at startup. Windows target only.
fn main() {
    #[cfg(windows)]
    winfsp::build::winfsp_link_delayload();
}
