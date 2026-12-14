# Installing Telegram Drive

> Status: under development, no public release yet. These are the
> intended install steps once a release is published.

## Windows

1. Run `TelegramDriveSetup.exe`.
2. An agreement window explains that a **Telegram Drive (T:)**
   drive will be added to File Explorer. Accept and install.
3. The app opens. Sign in with Telegram, create or choose a
   private channel, set a passphrase, and write the recovery
   codes down on paper.
4. Open Explorer: the T: drive is there. Copy-paste uploads.

To remove the drive: app Settings, **Remove drive**, confirm
the warning. The app stays; add the drive back any time from
Settings, **Add drive**, or from the notice at the top of the
app when no drive is connected.

Uninstalling removes the drive and the background service too;
nothing is left behind. You will be asked before the local
cache is deleted. Files in your Telegram channel are never
touched by uninstall.

### Building the installer

The installer script is `installer/windows/telegram-drive.iss`
(Inno Setup). On Windows: `cargo build --release` in `app/`,
place the WinFsp DLL and WinFsp installer next to the script,
then compile with ISCC. CI does this automatically and uploads
`TelegramDriveSetup.exe` as a build artifact.

## Linux

Planned: AppImage or .deb package. The drive mounts as a
folder, for example `~/TelegramDrive`, using FUSE, which most
Linux systems already have. Remove it from Settings, **Remove
drive**, or uninstall the package. Packaging is not done yet;
the FUSE mount layer is written and unit-tested, real-mount
testing on a normal Linux PC is still pending.

## Mac

Planned later. It will need macFUSE and a recent macOS.
Not tested yet.
