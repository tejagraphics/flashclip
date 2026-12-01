FlashClip 1.1 source
====================

Android shares files to the native Windows background receiver on a local
network. The receiver is C++20 using Winsock, Schannel, DPAPI and Win32
clipboard APIs. The bundled .NET tray receiver is no longer shipped.
No third-party runtime is needed. The older C# receiver is in the source
archive as an interoperability and migration reference.

Build the Windows receiver and installer
----------------------------------------

Use an x64 Visual Studio Developer Command Prompt with the C++ build tools
and a Windows 10 or 11 SDK. Run from the source directory.

  windows\Native\build.cmd build\native

To build the optional per-user installer, use Inno Setup 7.

  ISCC.exe windows\Setup\FlashClip.iss

Use FlashClip.cmd with the portable EXE for command-line controls. Both
are included in the installer. Run FlashClip.cmd help to see the commands.

Test the Windows receiver
-------------------------

Use the .NET 10 SDK for the test harness only. The tests start the native
receiver on loopback and isolate its clipboard from the user's clipboard.

  $env:FLASHCLIP_NATIVE_EXE = (Resolve-Path build/native/FlashClip.exe).Path
  dotnet run --project windows/Tests/FlashClip.Tests.csproj -c Release -- ./build/tests --native

Build Android
-------------

Use JDK 17, Android SDK Platform 35, and Android SDK Build-Tools 36.0.0.
Set ANDROID_HOME to the Android SDK path or select it in Android Studio.

  cd android
  .\gradlew.bat :app:assembleDebug

For a signed release, create a PKCS#12 keystore with alias flashclip. Set
FLASHCLIP_ANDROID_KEYSTORE to its absolute path and
FLASHCLIP_ANDROID_KEYSTORE_PASSWORD to its password, then run:

  .\gradlew.bat :app:assembleRelease

Android requires the same signing key to update an installed app in place.
The distribution key and its password are excluded from this archive.

Wire compatibility
------------------

The Android app and receiver use the existing FCL1 file protocol. Discovery
uses a directed IPv4 broadcast and a per-invitation selector. Pairing proves
knowledge of a 128-bit one-time code secret through certificate-bound HMAC,
then stores a random 256-bit peer token. Ongoing sessions use the pinned
certificate and authenticated TLS. The native receiver uses TLS 1.2 via
Schannel for compatibility with Windows 10 and Windows 11.

The receiver reuses the earlier Windows key and settings from the same
user's DPAPI-protected state. It stores the imported certificate and key in
the user's FlashClip certificate store. Android continues to use the saved
pin and peer token. Native transfers publish CF_HDROP with Copy preferred.
A single PNG also publishes the registered PNG format without decoding the
image in the resident process. Plain-text Android shares have no file URI
and are declined by the app.

The files in windows/Receiver and the older Android fixture document the
original implementation. Use windows/Native to build the current receiver.
