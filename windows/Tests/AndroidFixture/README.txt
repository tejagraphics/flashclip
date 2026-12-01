Android emulator integration fixture
====================================

This fixture creates real local files and shares their content URIs with
FlashClip using Android's SEND and SEND_MULTIPLE intents. It is used only
for integration tests and is excluded from both release installers.

To run the Windows side on an isolated desktop, use the .NET test project.

  dotnet run --project windows/Tests/FlashClip.Tests.csproj -c Release -- ./build/android-test --android-fixture

This writes fixture-ports.txt in the test directory. Its third line is
the test pairing code, valid for five minutes. The test service accepts
the Android emulator's host-alias traffic on Windows loopback only.
Use a scratch build of the Android app on a dedicated emulator. In that
scratch copy, set LocalNetwork.probe's broadcasts list to
listOf(InetAddress.getByName("10.0.2.2")). This routes discovery through the
emulator's host alias. The release app uses directed LAN broadcasts.

Build FixtureActivity.java with JDK 17 against the Android 35 android.jar.
Use the SDK's d8 and aapt tools to package it with the included manifest,
then zipalign and sign the fixture APK. Install the two test APKs on the
emulator and enter the test pairing code in FlashClip.

The fixture activity can share single, image, multiple, or text. For example,
this sends the three-file batch through Android's multi-file share intent.

  adb shell am start -n local.flashclip.fixture/.FixtureActivity --es share multiple

The receiver prints the received files and Android share-to-acknowledgment
time. Create fixture-disconnect in the test directory to drop the active
socket once and watch for automatic authentication on a new connection.
Create fixture-done to close the receiver early. The receiver otherwise
closes after 95 seconds.
