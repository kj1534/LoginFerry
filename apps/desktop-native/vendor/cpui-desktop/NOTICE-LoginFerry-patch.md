# LoginFerry downstream security patch

CPUI Desktop 0.4.3, published crate SHA-256:
488ea664d2958fb4f728261acae523b1e59c31720186a1f6718382ac257af406
Published VCS revision: 1ae45c625a4f63c00e7c4814a406711393dda7bc.
Source: https://crates.io/api/v1/crates/cpui-desktop/0.4.3/download

This downstream copy incorporates the upstream Windows single-instance
security fix from https://github.com/DEEIX-AI/cpui/pull/671,
commit a0adfef861300091566f426cef600517fadc05d8.
The filtered upstream patch applied without conflicts to the normalized
crate manifest and the four affected Rust files. The patch does not
change other CPUI versions or transport protocols.
Generated registry cache metadata and the unused crate lockfile are
not included. The upstream LICENSE and NOTICE are unchanged.

Modified files (post-patch SHA-256, original LF checkout):
- Cargo.toml: 1df68397b301ee3a0b8bb46bc3840e2122b105cf90a55fba1c6216d844ce6f79
- src/single_instance.rs: e028ff2e2ba46e46df152f6fc9f1521e79713e2f65b45f4f1c7af60629f750b0
- src/single_instance/platform.rs: b674701f88ceb81626db5b4a77d91471ead40caa1a54c994ccd62ac77542495b
- src/single_instance/platform/windows.rs: 632ffb25eca70a079549fa6de7dd473bc46f89bf19d74471bdb406fe512d4c91
- src/single_instance/tests.rs: 79e7ece5d9d182b6ddbdf171a3f1c5c21a3f61510f6852d0aca21f650aea9ec

The application fails closed on unreachable or unavailable instances.
Recheck the upstream fixed release before removing this vendor copy.
