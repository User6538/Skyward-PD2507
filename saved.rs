//! Where the networks gone into before are kept between starts: a file
//! beside the settings', on /metadata, written whole as they are.
//!
//! It is a file of the recovery's own and not the supplicant's: the
//! supplicant runs from the ramdisk, and what it writes is gone with it.

use anyhow::{Context, Result};
use skyward_net::saved::Saved;
use std::fs::{self, File};
use std::io::{ErrorKind, Write};

use crate::settings::with_metadata;

const FOLDER: &str = "/metadata/skyward";
const FILE: &str = "/metadata/skyward/networks.json";
/// What a write goes into first, to be moved over the file whole.
const WRITING: &str = "/metadata/skyward/networks.json.new";

/// What the file holds. A recovery that cannot read it joins no network by
/// itself rather than stopping, so why goes to the kernel log.
pub fn read() -> Saved {
    match with_metadata(read_file) {
        Ok(saved) => saved,
        Err(e) => {
            let _ = skyward_sys::kmsg(&format!("the networks kept were not read: {e:#}"));
            Saved::default()
        }
    }
}

fn read_file() -> Result<Saved> {
    match fs::read_to_string(FILE) {
        Ok(text) => match Saved::read(&text) {
            Ok(saved) => Ok(saved),
            Err(e) => {
                skyward_sys::kmsg(&format!("{FILE} does not read as networks, and is written afresh: {e:#}"))?;
                Ok(Saved::default())
            }
        },
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Saved::default()),
        Err(e) => Err(e).with_context(|| format!("read {FILE}")),
    }
}

/// Write `saved` whole: into a file beside it, flushed, then moved over it,
/// with /metadata writable only meanwhile.
pub fn write(saved: &Saved) -> Result<()> {
    with_metadata(|| {
        skyward_vab::metadata_writable(true)?;
        let wrote = write_file(saved);
        let back = skyward_vab::metadata_writable(false);
        wrote?;
        back
    })
}

fn write_file(saved: &Saved) -> Result<()> {
    fs::create_dir_all(FOLDER).with_context(|| format!("make {FOLDER}"))?;
    let mut file = File::create(WRITING).with_context(|| format!("make {WRITING}"))?;
    file.write_all(saved.text().as_bytes()).with_context(|| format!("write {WRITING}"))?;
    file.sync_all().with_context(|| format!("write {WRITING}"))?;
    fs::rename(WRITING, FILE).with_context(|| format!("move {WRITING} over {FILE}"))?;
    File::open(FOLDER).and_then(|folder| folder.sync_all()).with_context(|| format!("write {FOLDER}"))
}