//! Open SQL tabs, kept per `connection/database` in `sql_tabs.json` next to
//! `connections.json`, so the queries being written survive closing the
//! connection or the app. Closing a tab (its ×, ⌘W) is the way to drop one.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedSqlTab {
    pub title: String,
    pub text: String,
    /// The .sql file the tab is tied to (File ▸ Open / Save As).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<PathBuf>,
}

type TabFile = BTreeMap<String, Vec<SavedSqlTab>>;

fn path() -> PathBuf {
    crate::db::connections_path().with_file_name("sql_tabs.json")
}

/// The key tabs are kept under: they belong to one connection's database.
pub fn scope(connection: &str, database: &str) -> String {
    format!("{connection}/{database}")
}

fn read(path: &Path) -> TabFile {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn load_from(path: &Path, scope: &str) -> Vec<SavedSqlTab> {
    read(path).remove(scope).unwrap_or_default()
}

fn save_to(path: &Path, scope: &str, tabs: &[SavedSqlTab]) {
    let mut all = read(path);
    if tabs.is_empty() {
        all.remove(scope);
    } else {
        all.insert(scope.to_string(), tabs.to_vec());
    }
    if let Ok(text) = serde_json::to_string_pretty(&all) {
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        // Write then rename: a crash mid-write keeps the previous file.
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, text).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

pub fn load(scope: &str) -> Vec<SavedSqlTab> {
    load_from(&path(), scope)
}

pub fn save(scope: &str, tabs: &[SavedSqlTab]) {
    save_to(&path(), scope, tabs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tab(title: &str, text: &str) -> SavedSqlTab {
        SavedSqlTab {
            title: title.into(),
            text: text.into(),
            file: None,
        }
    }

    fn temp_file(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tusk-sql-tabs-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("sql_tabs.json")
    }

    #[test]
    fn round_trip_per_scope() {
        let p = temp_file("round");
        let a = vec![tab("SQL-1", "select 1"), tab("SQL-2", "select\n  2")];
        let b = vec![SavedSqlTab {
            file: Some("/tmp/q.sql".into()),
            ..tab("q.sql", "select * from t")
        }];
        save_to(&p, &scope("prod", "ORCL"), &a);
        save_to(&p, &scope("dev", "app"), &b);
        assert_eq!(load_from(&p, &scope("prod", "ORCL")), a);
        assert_eq!(load_from(&p, &scope("dev", "app")), b);
        assert!(load_from(&p, &scope("prod", "other")).is_empty());
    }

    #[test]
    fn saving_no_tabs_forgets_the_scope_only() {
        let p = temp_file("empty");
        save_to(&p, "x/1", &[tab("SQL-1", "a")]);
        save_to(&p, "y/1", &[tab("SQL-1", "b")]);
        save_to(&p, "x/1", &[]);
        assert!(load_from(&p, "x/1").is_empty());
        assert_eq!(load_from(&p, "y/1"), vec![tab("SQL-1", "b")]);
        assert!(!std::fs::read_to_string(&p).unwrap().contains("x/1"));
    }

    #[test]
    fn missing_or_broken_file_is_empty() {
        let p = temp_file("broken");
        assert!(load_from(&p, "x/1").is_empty());
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, "{ not json").unwrap();
        assert!(load_from(&p, "x/1").is_empty());
        // A save over a broken file starts it afresh.
        save_to(&p, "x/1", &[tab("SQL-1", "a")]);
        assert_eq!(load_from(&p, "x/1"), vec![tab("SQL-1", "a")]);
    }
}
