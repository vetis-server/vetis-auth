# vetis-auth

[![Crates.io downloads](https://img.shields.io/crates/d/vetis-auth)](https://crates.io/crates/vetis-auth) [![crates.io](https://img.shields.io/crates/v/vetis-auth?style=flat-square)](https://crates.io/crates/vetis-auth) [![Build Status](https://github.com/vetis-server/vetis-contrib/actions/workflows/rust.yml/badge.svg?event=push)](https://github.com/vetis-server/vetis-contrib/actions/workflows/rust.yml) ![Crates.io MSRV](https://img.shields.io/crates/msrv/vetis-auth) [![Documentation](https://docs.rs/vetis-auth/badge.svg)](https://docs.rs/vetis-auth/latest/vetis-auth) [![MIT licensed](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/vetis-server/vetis-auth/blob/main/LICENSE.md)  [![codecov](https://codecov.io/gh/vetis-server/vetis-auth/graph/badge.svg?token=T0HSBAPVSI)](https://codecov.io/gh/vetis-server/vetis-auth)

vetis-auth adds diffent auth types for your host path, choose the most appropriate one for your usecase!

## Features

- basic

## Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
vetis-auth = "0.1.0"
```

## Configuration

Below you can find instruction on how to configure many auth options availble
on vetis.

### Basic Auth

#### Using API

```rust,ignore
use vetis_auth::basic::{Algorithm, HookConfig} as BasicAuthHookConfig;

BasicAuthHookConfig::builder()
  .algorithm(Algorithm::BCrypt)
  .add_user("Steve", "Olsen")
  .build()?;
```

#### vetis.yaml

```yaml
name: "basic_auth"
matcher:
  type: "path"
  paths:
    - "/protected*"
algorithm: "bcrypt"
users:
  "username": "your-bcrypt-hashed-password"
```

#### Configuration Options

- **matcher**: If set, this hook will be only called if request meet the criteria defined by him, otherwise, all requests will call this hook (optional)
- **algorithm**: The algorithm to use to encrypt credentials, options available are bcrypt and argon2
- **users**: A list of key value pairs in form of usernane:password

### Feature Flags

Choose the appropriate runtime feature for your project:

- `runtime-tokio` (default): Use with Tokio runtime
- `basic-auth` (default): Basic auth support

## License

Licensed under either of

- Apache License, Version 2.0
  (LICENSE-APACHE or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license
  (LICENSE-MIT or <https://opensource.org/licenses/MIT>)

at your option.

## Author

Rogerio Pereira Araujo <rogerio.araujo@gmail.com>
