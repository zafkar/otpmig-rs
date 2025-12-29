use crate::migration::Payload;
use anyhow::{Result, anyhow};
use base64::Engine;
use clap::{Parser, Subcommand};
use prost::Message;
use std::{collections::HashMap, fmt::Debug, fs, path::PathBuf, time::Instant};
use totp_rs::{Secret, TOTP};
use url::Url;

mod migration {
    include!(concat!(env!("OUT_DIR"), "/migration.rs"));
}

#[derive(Debug, Clone, Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Subcommand)]
enum Command {
    Migration { link: String },
    Add { link: String },
    List,
    Gen { name: String },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let creds = load_creds()?;

    match cli.command {
        Command::Migration { link } => {
            let payload = decode_migration_url(&link)?;
            let creds = payload
                .otp_parameters
                .iter()
                .flat_map(convert_migration_to_totp)
                .fold(creds, |mut acc, cred| {
                    acc.insert(generate_name(&cred), cred);
                    acc
                });

            fs::write(config_path()?, &toml::to_string_pretty(&creds)?)?;
            println!("Added {} credentials successfully", creds.len());
        }
        Command::Add { link } => todo!(),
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
    }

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

fn load_creds() -> Result<HashMap<String, TOTP>> {
    if let Ok(txt_config) = fs::read_to_string(config_path()?) {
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
