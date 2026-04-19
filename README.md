# otpmig-rs

A Rust CLI tool for managing TOTP (Time-based One-Time Password) credentials with support for encrypted storage and migration from other authenticator apps.

## Features

- **Secure Storage**: Credentials are encrypted using the [age](https://age-encryption.org/) encryption tool
- **Migration Support**: Import credentials from Google Authenticator and other apps via migration URLs
- **Multiple Commands**: Add, list, generate OTP codes, and view QR codes
- **Keyring Integration**: Encryption keys are securely stored in your system keyring
- **Cross-platform**: Works on Linux, macOS, and other Unix-like systems

## Prerequisites

- Rust 1.70+ (for building from source)
- A system keyring service (for secure key storage)
- Protocol Buffers compiler (protoc) for building

## Installation

### Using Cargo (Recommended)

#### Install from your local clone

```bash
git clone https://github.com/yourusername/otpmig-rs.git
cd otpmig-rs
cargo install --path .
```

This will build the binary and install it to your Cargo bin directory (typically `~/.cargo/bin/`). Make sure `~/.cargo/bin` is in your `PATH`.

#### Build without installing globally

```bash
cargo build --release
./target/release/otpmig-rs --help
```

The binary will be available at `./target/release/otpmig-rs`.

### From crates.io (when published)

Once published to crates.io:

```bash
cargo install otpmig-rs
```

This will automatically download, compile, and install the latest version.

## Usage

### Add a Credential

Add a new TOTP credential using a provisioning URI:

```bash
otpmig-rs add "otpauth://totp/user@example.com?secret=..."
```

### Import from Migration URL

Import multiple credentials from a Google Authenticator migration export:

```bash
otpmig-rs migration "otpauth-migration://..."
```

### List All Credentials

Display all stored credential names:

```bash
otpmig-rs list
```

### Generate OTP Code

Generate the current OTP code for a specific credential:

```bash
otpmig-rs gen "issuer-account"
```

### View QR Code

Display a QR code for a credential (useful for adding to other devices):

```bash
otpmig-rs qr "issuer-account"
```

The output is a data URI that can be viewed in a browser or terminal QR decoder.

## Configuration

Credentials are stored in:
- **Linux/macOS**: `~/.config/totp/secret.toml` (encrypted)

The encryption key is automatically generated on first use and securely stored in your system keyring under the service name `otprs`.

## How It Works

1. On first run, the tool generates an age encryption keypair
2. The keypair is stored in your system keyring (protected by your login password)
3. Credentials are serialized as TOML and encrypted with age
4. All stored credentials are encrypted at rest

## Security Considerations

- Credentials are encrypted using industry-standard age encryption
- Encryption keys never touch disk in plaintext
- Keys are managed by your system's keyring service
- The tool runs locally with no external network calls for credential management

## Building

```bash
cargo build --release
```

The compiled binary will be in `target/release/otpmig-rs`.

## License

MIT

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.
