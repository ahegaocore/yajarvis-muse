# Vendored crates

The Muse contour (native login, Noise transport, chat client) is vendored
here so the plugin builds standalone. These crates come from a larger
client codebase and are trimmed to what this plugin actually reaches:

- `muse-spike` — live client: connect, subscribe, send, history, native
  login transport. Kept modules: `auth_transport`, `bff`, `chat_send`,
  `client`, `http`, `live`, `live_plan`, `platform`, `sxs`,
  `thread_events`, `widget_kinds`, plus `mutations` reduced to the two
  reaction helpers `client` calls. Dropped: mock server, route/data
  surfaces, image media, session-health and voyager modules, the spike
  binary, and all unit tests.
- `muse-auth` — auth state machine and native login. Kept: `hatch_auth`,
  `native_login`, `password_crypto`, `session` and the root types.
  Dropped: every other module (activation, passkey ceremony, saved
  consent, cycle tables, ...) and all unit tests.
- `muse-api` — VM method registry and typed request builders. Kept:
  `call`, `groups`, `i18n`, `i18n_tables`, `options`, `registry`, plus
  `groups3` reduced to the single `reactions_toggle` builder. Dropped:
  the remaining builder queues, response shapes, BFF/tRPC tables and all
  unit tests.
- `muse-proto` — Noise XX transport and protobuf framing. Kept:
  `attestation` (with its AMD root certificates), `envelope`, `handshake`,
  `policy`, `subscription`, `transport`, `wire`, `ws`, `zstd_codec`.
  Dropped: navigation/restart/accept-language policy modules, cycle
  tables and all unit tests.

Kept code is verbatim apart from module lists, crate doc headers and the
two reduced modules noted above.
