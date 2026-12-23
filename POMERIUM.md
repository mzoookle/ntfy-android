# Android sign-in with Pomerium

Use the F-Droid variant for your private server. Set NTFY_SERVER_URL to the
external HTTPS origin, without a path. Setting it enables mandatory sign-in,
locks subscriptions to that origin and changes the application ID to
net.mzoookle.ntfy (.debug for debug builds). Use the same origin for updates.
An omitted URL or a Play build keeps upstream authentication. NTFY_AUTO_SUBSCRIBE
defaults to true on Android and controls importing the list. The actual topic
names belong in the server configuration.

    ./gradlew -PNTFY_SERVER_URL=https://ntfy.example.net -PNTFY_AUTO_SUBSCRIBE=true :app:testFdroidDebugUnitTest :app:assembleFdroidDebug

The same Gradle properties can go in ~/.gradle/gradle.properties. Use a
stable signing key for releases. Keep secrets out of the APK.

## Server prerequisites

* Serve the login API at /.pomerium/api/v1/login. The programmatic redirect
  goes to http://localhost on an ephemeral port with a random path. Keep
  localhost allowed. No external callback listener or public API bypass is needed.
* Require authentication on /v1/account, topic APIs and WebSockets. Enable
  WebSockets and forward trusted identity headers as in the web deployment.
  Limit public PWA exceptions to the exact assets needed. Strip client-supplied
  identity headers. Use a certificate trusted by Android and the browser.
* Each preferred_username must exist in ntfy or be provisioned via auth-access.
  Set NTFY_AUTO_SUBSCRIBE=announcements,alerts,comments-requests on the server.
  Verify GET /v1/account returns username, role and auto_subscribe for the user.
  A public/anonymous response will fail login. Never log session headers,
  browser callback URLs or tokens.

## Device test

1. Install the debug APK. Grant local network access if using split DNS.
   Tap Sign in with Keycloak and complete the browser flow within three minutes.
   Close the tab when prompted. Allow notifications and background operation.
2. Check that readable defaults appear once, then mute a topic, reopen the app
   and verify its settings survive. New subscriptions use instant delivery.
   Defaults are additive and a removed subscription returns on the next sync.
   Removing a topic from the server list leaves its local subscription intact.
3. Publish a test message to alerts from another authorized device, then repeat
   with the phone locked. Check WebSocket access and battery restrictions.
4. Expire the Pomerium session. Reopen the main screen and sign in again.
   Background delivery may pause until reauthentication. No silent renewal.
5. To change users, choose Account and sign out. Confirmation clears ALL app
   data on this device, including settings and history. It does not revoke
   a server session or sign out the browser. Sign out there separately.

The app uses standard Android TLS for login and account sync. Keep the original
browser session private. A previously authenticated device can read its cached
data offline. This is a single-account client, not a remote device lock.
