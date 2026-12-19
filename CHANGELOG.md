# Changelog

## 1.3.0 (2026-12-19)
- BDS 1.26.71.1 (Endstone 0.11.18) profiles for Linux x86-64 and Windows x64. The login call site, the copy helper and the field offsets are unchanged from 1.26.70.3. Tested on a Linux and a Windows server.
- The bundled profiles are tried before the shim's built-in one. On Windows the built-in profile (made for 1.26.65.1) matched later builds by signature first, so the log named the wrong BDS build.

## 1.2.0 (2026-12-13)
- BDS 1.26.70.3 (Endstone 0.11.17) profiles for Linux x86-64 and Windows x64. The login call site and field offsets are unchanged. The Windows profile matches bedrock_server.exe 1.26.70.3 but has not yet been run on a Windows server.
- Bundled profiles are tried newest build first, this OS first. Before, an older profile whose signature still matched could be picked, and the log named the wrong BDS build.
- README: one-wheel install for Linux and Windows; the shim is a `.so` on Linux and a `.dll` on Windows.

## 1.1.0 (2026-11-20)
- Windows BDS support. One wheel for both systems: `libxuidforward.so` and `libxuidforward.dll` are bundled and the plugin loads the right one.
- Profiles: Linux 1.26.51.1, 1.26.60.6 and 1.26.65.1; Windows 1.26.65.1 (Endstone 0.11.16).

## 1.0.7 (2026-11-06)
- A proxy in its own Docker container is refused with "not an address of this machine"; the message now says what to do, and the README explains `allowed_sources` for that case.

## 1.0.6 (2026-11-05)
- `require_self_signed_id_match` is off by default. It only passed for Beacon Proxy's logins, so other proxies such as WaterdogPE were refused. Existing configs keep their old value.

## 1.0.5 (2026-11-05)
- Proxies on another machine: with `forwarding_secret_file` and `beacon_server_name` set, a login is trusted by Beacon Proxy's signature instead of its source address.

## 1.0.4 (2026-11-05)
- BDS 1.26.60.6 (Endstone 0.11.15). The hook moved to the `PlayerAuthenticationInfo` copy in `ServerNetworkHandler::_processValidatedLoginPacket`.
- Profiles ship inside the wheel and the matching one is picked automatically; `plugins/xuidforward/profile.json` still overrides.

## 1.0.2 (2026-09-25)
- The patch site is found by signature instead of a fixed address, so it survives builds that only shift addresses. It fails closed without a unique match.

## 1.0.1 (2026-09-25)
- First release, for BDS 1.26.51.1 (Linux x86-64).
