### Fixed

- ade-yolo asks Paseo for Cursor's controls with `cursor/<model>` instead of a bare `cursor`, so creating a Cursor agent (for example Composer 2.5) no longer fails with `Expected config.provider in "provider/model" format`. (#1286)
