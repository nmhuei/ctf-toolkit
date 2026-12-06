use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{Challenge, ChallengeId, FlagState};
use ctf_core::sanitize::sanitize_dir_name;
use ctf_core::secret::SecretString;
use ctf_storage::atomic::{AtomicFile, MODE_PRIVATE, resolve_contained_target};
use ctf_storage::db::{WorkspaceDb, digest_flag, preview_flag};
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoardedEntry {
    pub challenge_id: ChallengeId,
    pub challenge_name: String,
    pub category: String,
    pub flag: SecretString,
    pub flag_digest: String,
    pub flag_preview: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoardOutcome {
    Stashed {
        challenge_id: ChallengeId,
        challenge_name: String,
        flag_path: PathBuf,
        flag_digest: String,
    },
    RefusedAlreadyCorrect {
        challenge_id: ChallengeId,
        challenge_name: String,
    },
    Removed {
        challenge_id: ChallengeId,
        challenge_name: String,
        db_removed: bool,
        file_deleted: bool,
    },
}

pub struct HoardService;

impl HoardService {
    pub fn stash(
        db: &WorkspaceDb,
        ws: &Path,
        challenge_ref: &str,
        flag: &str,
        force: bool,
    ) -> CtfResult<HoardOutcome> {
        let trimmed = flag.trim();
        if trimmed.is_empty() {
            return Err(CtfError::validation("flag", "flag must not be empty"));
        }

        let challenge = db.find_challenge(challenge_ref)?;
        if challenge.flag_state == FlagState::SubmittedCorrect && !force {
            return Ok(HoardOutcome::RefusedAlreadyCorrect {
                challenge_id: challenge.id,
                challenge_name: challenge.name,
            });
        }

        let digest = digest_flag(trimmed);
        let secret_flag = SecretString::new(trimmed);
        let rel_flag_path = resolve_challenge_flag_rel_path(&challenge);
        let payload = format!("{trimmed}\n");
        let prev_file_bytes = read_contained_file_if_present(ws, &rel_flag_path)?;

        AtomicFile::write_atomic_contained(ws, &rel_flag_path, payload.as_bytes(), MODE_PRIVATE)?;

        let tx_res = db.transaction(|tx_db| {
            tx_db.set_hoarded_flag(&challenge.id, &secret_flag, &digest)?;
            tx_db.set_flag_state(&challenge.id, FlagState::Hoarded)?;
            Ok(())
        });
        if let Err(err) = tx_res {
            rollback_flag_file(ws, &rel_flag_path, prev_file_bytes.as_deref());
            return Err(err);
        }

        let abs_flag_path = ws.join(&rel_flag_path);
        Ok(HoardOutcome::Stashed {
            challenge_id: challenge.id,
            challenge_name: challenge.name,
            flag_path: abs_flag_path,
            flag_digest: digest,
        })
    }

    pub fn remove(db: &WorkspaceDb, ws: &Path, challenge_ref: &str) -> CtfResult<HoardOutcome> {
        let challenge = db.find_challenge(challenge_ref)?;
        let rel_flag_path = resolve_challenge_flag_rel_path(&challenge);
        let prev_file_bytes = read_contained_file_if_present(ws, &rel_flag_path)?;

        let file_deleted = remove_contained_file_if_present(ws, &rel_flag_path)?;

        let tx_res = db.transaction(|tx_db| {
            let removed = tx_db.remove_hoarded_flag(&challenge.id)?;
            if challenge.flag_state == FlagState::Hoarded {
                tx_db.set_flag_state(&challenge.id, FlagState::None)?;
            }
            Ok(removed)
        });
        let db_removed = match tx_res {
            Ok(removed) => removed,
            Err(err) => {
                if file_deleted {
                    rollback_flag_file(ws, &rel_flag_path, prev_file_bytes.as_deref());
                }
                return Err(err);
            }
        };

        Ok(HoardOutcome::Removed {
            challenge_id: challenge.id,
            challenge_name: challenge.name,
            db_removed,
            file_deleted,
        })
    }

    pub fn list(db: &WorkspaceDb) -> CtfResult<Vec<HoardedEntry>> {
        let records = db.list_hoarded_flags_with_challenge_meta()?;
        let mut out = Vec::with_capacity(records.len());

        for rec in records {
            let challenge_name = rec
                .challenge_name
                .unwrap_or_else(|| rec.challenge_id.as_str().to_owned());
            let category = rec
                .canonical_category
                .unwrap_or_else(|| String::from("general"));
            let flag_preview = preview_flag(rec.flag.expose_secret());
            out.push(HoardedEntry {
                challenge_id: rec.challenge_id,
                challenge_name,
                category,
                flag: rec.flag,
                flag_digest: rec.flag_digest,
                flag_preview,
                updated_at: rec.updated_at,
            });
        }

        Ok(out)
    }
}

pub(crate) fn resolve_challenge_flag_rel_path(challenge: &Challenge) -> PathBuf {
    if let Some(local_dir) = &challenge.local_dir {
        let trimmed = local_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("flag.txt");
        }
    }
    let cat_segment = if challenge.canonical_category.trim().is_empty() {
        sanitize_dir_name(&challenge.category)
    } else {
        sanitize_dir_name(&challenge.canonical_category)
    };
    let name_segment = sanitize_dir_name(&challenge.name);
    PathBuf::from(cat_segment).join(name_segment).join("flag.txt")
}

const MAX_HOARD_FILE_BYTES: u64 = 64 * 1024;

fn read_contained_file_if_present(root: &Path, rel: &Path) -> CtfResult<Option<Vec<u8>>> {
    let target = match resolve_contained_target(root, rel, false) {
        Ok(path) => path,
        Err(CtfError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(err) => return Err(err),
    };
    match std::fs::symlink_metadata(&target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_HOARD_FILE_BYTES
            {
                return Ok(None);
            }
            let bytes = std::fs::read(&target)
                .map_err(|err| CtfError::io(format!("reading {}", target.display()), err))?;
            Ok(Some(bytes))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(CtfError::io(format!("inspecting {}", target.display()), err)),
    }
}

fn rollback_flag_file(ws: &Path, rel_flag_path: &Path, prev_bytes: Option<&[u8]>) {
    match prev_bytes {
        Some(bytes) => {
            let _ = AtomicFile::write_atomic_contained(ws, rel_flag_path, bytes, MODE_PRIVATE);
        }
        None => {
            let _ = remove_contained_file_if_present(ws, rel_flag_path);
        }
    }
}

pub(crate) fn remove_contained_file_if_present(root: &Path, rel: &Path) -> CtfResult<bool> {
    let target = match resolve_contained_target(root, rel, false) {
        Ok(path) => path,
        Err(CtfError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Ok(false);
        }
        Err(err) => return Err(err),
    };

    match std::fs::symlink_metadata(&target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CtfError::validation(
                    "path",
                    format!("refusing to remove symlink flag file {}", target.display()),
                ));
            }
            if meta.is_dir() {
                return Err(CtfError::validation(
                    "path",
                    format!("expected file but found directory at {}", target.display()),
                ));
            }
            std::fs::remove_file(&target)
                .map_err(|err| CtfError::io(format!("removing {}", target.display()), err))?;
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(CtfError::io(format!("inspecting {}", target.display()), err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctf_core::models::SolveState;
    use tempfile::tempdir;

    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    fn sample_challenge(id: &str, name: &str, local_dir: &str, flag_state: FlagState) -> Challenge {
        Challenge {
            id: ChallengeId::from(id),
            name: name.to_owned(),
            category: String::from("Crypto"),
            canonical_category: String::from("crypto"),
            points: 250,
            solve_state: SolveState::Unsolved,
            flag_state,
            local_dir: Some(local_dir.to_owned()),
            ..Challenge::default()
        }
    }

    #[test]
    fn hoard_stash_list_refuse_submitted_correct_and_remove() -> CtfResult<()> {
        let ws = tempdir()?;
        let db = WorkspaceDb::open(ws.path())?;
        let ch = sample_challenge("11", "RSA Warmup", "crypto/RSA_Warmup", FlagState::None);
        db.upsert_challenge(&ch)?;

        let outcome = HoardService::stash(&db, ws.path(), "RSA Warmup", "FLAG{hoarded_local_1}", false)?;
        let flag_path = match outcome {
            HoardOutcome::Stashed {
                challenge_id,
                flag_path,
                ..
            } => {
                assert_eq!(challenge_id, ChallengeId::from("11"));
                flag_path
            }
            other => {
                return Err(CtfError::internal(format!("unexpected stash outcome: {other:?}")));
            }
        };

        assert_eq!(
            std::fs::read_to_string(&flag_path)?,
            "FLAG{hoarded_local_1}\n"
        );
        #[cfg(unix)]
        {
            let mode = std::fs::metadata(&flag_path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let listed = HoardService::list(&db)?;
        assert_eq!(listed.len(), 1);
        let first = listed
            .first()
            .ok_or_else(|| CtfError::internal("missing hoarded entry"))?;
        assert_eq!(first.challenge_id, ChallengeId::from("11"));
        assert_eq!(first.flag.expose_secret(), "FLAG{hoarded_local_1}");

        db.set_flag_state(&ChallengeId::from("11"), FlagState::SubmittedCorrect)?;
        let refused = HoardService::stash(&db, ws.path(), "11", "FLAG{new_flag}", false)?;
        assert!(matches!(refused, HoardOutcome::RefusedAlreadyCorrect { .. }));

        let forced = HoardService::stash(&db, ws.path(), "11", "FLAG{forced_flag}", true)?;
        assert!(matches!(forced, HoardOutcome::Stashed { .. }));
        assert_eq!(
            std::fs::read_to_string(&flag_path)?,
            "FLAG{forced_flag}\n"
        );

        let removed = HoardService::remove(&db, ws.path(), "11")?;
        assert!(matches!(
            removed,
            HoardOutcome::Removed {
                db_removed: true,
                file_deleted: true,
                ..
            }
        ));
        assert!(!flag_path.exists());
        assert!(HoardService::list(&db)?.is_empty());
        let reloaded = db
            .get_challenge(&ChallengeId::from("11"))?
            .ok_or_else(|| CtfError::internal("challenge disappeared"))?;
        assert_eq!(reloaded.flag_state, FlagState::None);

        Ok(())
    }

    #[test]
    fn hoard_stash_rolls_back_orphaned_flag_file_on_db_write_failure() -> CtfResult<()> {
        let ws = tempdir()?;
        let db = WorkspaceDb::open(ws.path())?;
        let ch = sample_challenge("12", "Broken Db", "crypto/Broken_Db", FlagState::None);
        db.upsert_challenge(&ch)?;

        let rel_flag_path = resolve_challenge_flag_rel_path(&ch);
        let abs_flag_path = ws.path().join(&rel_flag_path);

        let _ = db.connection().execute_batch("PRAGMA query_only = ON;");
        let err = HoardService::stash(&db, ws.path(), "12", "FLAG{should_rollback}", false);
        assert!(err.is_err());
        assert!(!abs_flag_path.exists());

        let _ = db.connection().execute_batch("PRAGMA query_only = OFF;");
        assert!(HoardService::list(&db)?.is_empty());

        HoardService::stash(&db, ws.path(), "12", "FLAG{original}", false)?;
        assert_eq!(std::fs::read_to_string(&abs_flag_path)?, "FLAG{original}\n");

        let _ = db.connection().execute_batch("PRAGMA query_only = ON;");
        let overwrite_err = HoardService::stash(&db, ws.path(), "12", "FLAG{failed_overwrite}", false);
        assert!(overwrite_err.is_err());
        assert_eq!(std::fs::read_to_string(&abs_flag_path)?, "FLAG{original}\n");

        let remove_err = HoardService::remove(&db, ws.path(), "12");
        assert!(remove_err.is_err());
        assert_eq!(std::fs::read_to_string(&abs_flag_path)?, "FLAG{original}\n");

        let _ = db.connection().execute_batch("PRAGMA query_only = OFF;");
        std::fs::remove_file(&abs_flag_path)?;
        let cleaned = HoardService::remove(&db, ws.path(), "12")?;
        assert!(matches!(
            cleaned,
            HoardOutcome::Removed {
                db_removed: true,
                file_deleted: false,
                ..
            }
        ));
        assert!(HoardService::list(&db)?.is_empty());
        let reloaded = db
            .get_challenge(&ChallengeId::from("12"))?
            .ok_or_else(|| CtfError::internal("challenge disappeared"))?;
        assert_eq!(reloaded.flag_state, FlagState::None);
        Ok(())
    }
}
