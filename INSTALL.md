# Installing Tele Stash

> Status: under development, no public release yet. These are the
> intended install steps once a release is published.

## Windows

You need Windows 10 or 11 on a 64-bit (x64) PC, administrator
rights to install, and a Telegram account. Setup also installs
WinFsp, the separate open-source drive component the Tele Stash
drive runs on, if it is not already on the PC. Uninstalling
Tele Stash leaves WinFsp in place, because other programs may
use it; remove it in Windows Settings if nothing else needs it.

1. Run `TeleStashSetup.exe` and allow the administrator prompt.
2. Read the agreement window. It explains that a
   **Tele Stash** drive (usually **T:**) will be added to
   File Explorer, that Tele Stash is unofficial and not
   approved by Telegram,
   that your account could be at risk, and that this must never
   be your only backup. Installation continues only if you
   select **I agree to this agreement**.
3. The app opens. Sign in with Telegram, create or choose a
   private channel, set a passphrase, and write the recovery
   codes down on paper.
4. Open Explorer: the Tele Stash drive is there, usually
   as T:. If T: was already taken, Setup uses the first
   free letter instead; the app shows the letter on its
   main page and in Settings, **Drive letter**, where you
   can also change it. Copy-paste uploads.

To remove the drive: app Settings, **Remove drive**, confirm
the warning. The app stays; add the drive back any time from
Settings, **Add drive**, or from the notice at the top of the
app when no drive is connected.

Uninstalling removes the drive and the background service too.
At the start of uninstall you will be asked whether the local
cache, and your local sign-in and settings, should also be
deleted; nothing local is deleted unless you say yes. WinFsp
stays installed, as above. Files in your Telegram channel are
never touched by uninstall.

### Building the installer

The installer script is `installer/windows/telestash.iss`
(Inno Setup), with the agreement in
`installer/windows/agreement.txt` and wizard images beside it
(regenerate them with `make-wizard-images.py`). On Windows:
`cargo build --release` in `app/`, place the WinFsp DLL and
WinFsp installer next to the script, then compile with ISCC.
CI does this automatically, checks that every installer input
and the agreement's key warnings are present, verifies the
setup file was produced, and uploads `TeleStashSetup.exe` as a
build artifact.

## Linux

Planned: AppImage or .deb package. The drive mounts as a
folder, `~/TeleStash`, using FUSE, which most Linux systems
already have, while the app is running. Remove it from
Settings, **Remove drive**, or uninstall the package.
Packaging is not done yet; real-mount testing on a normal
Linux PC is still pending.

## Mac

No drive letter on a Mac: Tele Stash mounts as a folder,
`~/TeleStash`, and works like a drive inside it while the app
is running. Quitting the app unmounts the folder; locking it
leaves only a notice file inside. Remove or add it back from
Settings, **Remove drive**. If `~/TeleStash` already holds
your own files, the app never mounts over them; it uses the
next free name instead, such as `~/TeleStash-2`, and shows
the folder it picked in the app status.

1. Use macOS 26 or later: the folder mount uses macFUSE's
   FSKit backend, and older macOS versions are not supported.
   Install [macFUSE](https://macfuse.github.io/). The first time,
   allow macFUSE in System Settings,
   General, Login Items & Extensions, File System Extensions.
2. Get the app: CI builds an unsigned macOS binary
   (`telestash-macos-binaries` artifact), or build from source
   with `cargo build --release -p td-app` in `app/` after
   installing macFUSE and pkgconf
   (`brew install --cask macfuse`, `brew install pkgconf`).
3. The build is not signed with a paid Apple certificate, so
   the first launch may need right-click, Open, or System
   Settings, Privacy & Security, Open Anyway. There is no
   `.app` bundle or installer yet.

Not tested on a real Mac yet.

## Environment variables (advanced)

These are trusted-environment knobs, not settings for normal use. Anyone who can set them for the app process can change where state lives or weaken a network guard, so only set them in an environment you control.

- `TD_HOME`: absolute path for Tele Stash local state instead of the default profile folder. Relative paths are ignored.
- `TD_ALLOW_INSECURE_PROXY_AUTH=1`: allows a credential-bearing proxy on a non-loopback host. Proxy credentials would cross that network in plaintext; only use it on a network you trust.
