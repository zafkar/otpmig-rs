use crate::migration::Payload;
use age::{
    secrecy::ExposeSecret,
    x25519::{Identity, Recipient},
};
use anyhow::{Result, anyhow};
use base64::Engine;
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use prost::Message;
use qrcode::{QrCode, render::unicode};
use std::{collections::HashMap, fmt::Debug, fs, io, path::PathBuf, str::FromStr};
use totp_rs::TOTP;
use url::Url;

mod migration {
    include!(concat!(env!("OUT_DIR"), "/migration.rs"));
}

const KEYRING_SERVICE: &str = "otprs";

#[derive(Debug, Clone, Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Subcommand)]
enum Command {
    Migration {
        link: String,
    },
    Add {
        link: String,
    },
    List,
    Gen {
        name: String,
    },
    QR {
        name: String,
        #[arg(long, value_enum, default_value_t = QrFormat::Term)]
        format: QrFormat,
    },
    Shell {
        shell: Shell,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum QrFormat {
    Term,
    Base64,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let mut creds = load_creds()?;

    match cli.command {
        Command::Migration { link } => {
            let payload = decode_migration_url(&link)?;
            let creds = payload
                .otp_parameters
                .iter()
                .flat_map(convert_migration_to_totp)
                .try_fold(creds, |mut acc, cred| {
                    if let Some(k) = acc.insert(generate_name(&cred), cred) {
                        Err(anyhow!("Key already exists : {k:#?}"))
                    } else {
                        Ok(acc)
                    }
                })?;
            save_creds(creds)?;
            println!(
                "Added {} credentials successfully",
                payload.otp_parameters.len()
            );
        }
        Command::Add { link } => {
            let totp = TOTP::from_url(link)?;
            let name = generate_name(&totp);
            match creds.entry(name.clone()) {
                std::collections::hash_map::Entry::Occupied(occupied_entry) => {
                    println!("Key alredy exists : {:#?}", occupied_entry.get())
                }
                std::collections::hash_map::Entry::Vacant(_vacant_entry) => {
                    creds.insert(name, totp.clone());
                    save_creds(creds)?;
                    println!("Added {:#?}", &totp);
                }
            }
        }
        Command::List => {
            for cred in creds.keys() {
                println!("{}", cred);
            }
        }
        Command::Gen { name } => {
            if let Some(cred) = creds.get(&name) {
                println!("{}", cred.generate_current()?);
            } else {
                println!("Could not find the target credential")
            }
        }
        Command::QR { name, format } => {
            if let Some(cred) = creds.get(&name) {
                match format {
                    QrFormat::Base64 => println!(
                        "data:image/png;base64,{}",
                        cred.get_qr_base64()
                            .map_err(|e| anyhow!("Couldn't convert to QR : {e}"))?
                    ),
                    QrFormat::Term => display_qr(cred)?,
                }
            } else {
                println!("Could not find the target credential")
            }
        }
        Command::Shell { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "otp", &mut io::stdout());
        }
    }

    Ok(())
}

fn display_qr(cred: &TOTP) -> Result<()> {
    let url = cred.get_url();
    let qr = QrCode::new(url.as_bytes())?;
    let img = qr
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .build();
    println!("{}", img);
    Ok(())
}

type Creds = HashMap<String, TOTP>;
fn save_creds(creds: Creds) -> Result<()> {
    let (_, pubkey) = get_age_key()?;
    let txt_config = toml::to_string_pretty(&creds)?;
    let bin_crypt_config = age::encrypt(&pubkey, txt_config.as_bytes())?;
    fs::write(config_path()?, &bin_crypt_config)?;
    Ok(())
}

fn generate_name(cred: &TOTP) -> String {
    if let Some(issuer) = &cred.issuer
        && !issuer.is_empty()
    {
        format!("{issuer}-{}", cred.account_name)
    } else {
        cred.account_name.clone()
    }
}

fn config_path() -> Result<PathBuf> {
    let mut path = dirs::config_dir().ok_or(anyhow!("No config dir"))?;
    path.push("totp");
    if !path.exists() {
        fs::create_dir_all(&path)?;
    }
    path.push("secret.toml");
    Ok(path)
}

fn get_age_key() -> Result<(Identity, Recipient)> {
    let cred = keyring::Entry::new(KEYRING_SERVICE, &std::env::var("USER")?)?;
    let password = match cred.get_password() {
        Ok(pass) => pass,
        Err(keyring::Error::NoEntry) => {
            let key = age::x25519::Identity::generate();
            let pubkey = key.to_public();
            let pass = format!("{}/{}", &key.to_string().expose_secret(), pubkey);
            cred.set_password(&pass)?;
            pass
        }
        Err(e) => return Err(anyhow!("{e}")),
    };

    let (key_txt, pubkey_txt) = password
        .split_once("/")
        .ok_or(anyhow!("Invalid password in keyring : No '/'"))?;
    let key = age::x25519::Identity::from_str(key_txt).map_err(|e| anyhow!(e))?;
    let pubkey = age::x25519::Recipient::from_str(pubkey_txt).map_err(|e| anyhow!(e))?;
    Ok((key, pubkey))
}

fn load_creds() -> Result<Creds> {
    if let Ok(crypted_config) = fs::read(config_path()?) {
        let (identity, _) = get_age_key()?;
        let bin_decrypted = age::decrypt(&identity, &crypted_config)?;
        let txt_config = String::from_utf8_lossy(&bin_decrypted);
        Ok(toml::from_str(&txt_config)?)
    } else {
        Ok(HashMap::new())
    }
}

fn decode_migration_url(link: &str) -> Result<Payload> {
    let url = Url::parse(link)?;

    let query = url.query_pairs().fold(HashMap::new(), |mut acc, (k, v)| {
        acc.insert(k, v);
        acc
    });

    let data = query
        .get("data")
        .map(|s| s.to_string())
        .ok_or(anyhow!("No data key"))?;

    let decoded = base64::prelude::BASE64_STANDARD.decode(data)?;

    let payload = migration::Payload::decode(&*decoded)?;

    Ok(payload)
}

fn algo_conv(algo: migration::payload::otp_parameters::Algorithm) -> Option<totp_rs::Algorithm> {
    match algo {
        migration::payload::otp_parameters::Algorithm::Unspecified => None,
        migration::payload::otp_parameters::Algorithm::Sha1 => Some(totp_rs::Algorithm::SHA1),
        migration::payload::otp_parameters::Algorithm::Sha256 => Some(totp_rs::Algorithm::SHA256),
        migration::payload::otp_parameters::Algorithm::Sha512 => Some(totp_rs::Algorithm::SHA512),
        migration::payload::otp_parameters::Algorithm::Md5 => None,
    }
}

fn digit_conv(digit: migration::payload::otp_parameters::DigitCount) -> Option<usize> {
    match digit {
        migration::payload::otp_parameters::DigitCount::Six => Some(6),
        migration::payload::otp_parameters::DigitCount::Eight => Some(8),
        _ => None,
    }
}

fn convert_migration_to_totp(otpparam: &migration::payload::OtpParameters) -> Option<TOTP> {
    if let Some(algorithm) = algo_conv(otpparam.algorithm())
        && let Some(digits) = digit_conv(otpparam.digits())
    {
        Some(TOTP {
            algorithm,
            digits,
            skew: 1,
            step: 30,
            secret: otpparam.secret.clone(),
            issuer: Some(otpparam.issuer.clone()),
            account_name: otpparam.name.clone(),
        })
    } else {
        None
    }
}
