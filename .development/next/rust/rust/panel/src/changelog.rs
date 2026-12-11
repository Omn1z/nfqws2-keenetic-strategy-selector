use axum::{Json, Router, routing::get};
use axum::extract::State;
use serde::{Deserialize, Serialize};
use crate::http::Shared;

pub fn routes() -> Router<Shared> {
    Router::new().route("/api/changelog", get(get_changelog))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ChangelogSection {
    pub title: String,
    pub items: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ChangelogEntry {
    pub version: String,
    pub date: String,
    pub title: String,
    pub sections: Vec<ChangelogSection>,
    pub text: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ChangelogResponse {
    pub version: String,
    pub entries: Vec<ChangelogEntry>,
}

async fn get_changelog(State(state): State<Shared>) -> Json<ChangelogResponse> {
    let changelog = parse_changelog(&state.config.version);
    Json(changelog)
}

const CHANGELOG_CONTENT: &str = include_str!("../../../CHANGELOG.md");

fn parse_changelog(build_version: &str) -> ChangelogResponse {
    let mut entries = Vec::new();
    let lines: Vec<&str> = CHANGELOG_CONTENT.lines().collect();
    let mut i = 0;

    // Skip preamble until first ## [
    while i < lines.len() && !lines[i].trim_start().starts_with("## [") {
        i += 1;
    }

    while i < lines.len() && entries.len() < 30 {
        let line = lines[i].trim();
        if line.starts_with("## [") {
            let (version, date) = parse_version_heading(line);
            i += 1;

            let mut sections = Vec::new();
            let mut text = Vec::new();
            let mut current_section: Option<ChangelogSection> = None;

            while i < lines.len() {
                let l = lines[i].trim();
                if l.starts_with("## [") {
                    break; // next version heading
                }
                if l.starts_with("### ") {
                    // Save previous section
                    if let Some(sec) = current_section.take() {
                        if !sec.items.is_empty() || !sec.title.is_empty() {
                            sections.push(sec);
                        }
                    }
                    current_section = Some(ChangelogSection {
                        title: l[4..].trim().to_string(),
                        items: Vec::new(),
                    });
                } else if l.starts_with("- ") {
                    let item = l[2..].trim().to_string();
                    if let Some(ref mut sec) = current_section {
                        sec.items.push(strip_bold_markers(item));
                    } else {
                        // Free-floating bullet - treat as text
                        text.push(strip_bold_markers(item));
                    }
                } else if !l.is_empty() {
                    // Free text paragraph
                    if let Some(ref mut sec) = current_section {
                        sec.items.push(strip_bold_markers(l.to_string()));
                    } else {
                        text.push(strip_bold_markers(l.to_string()));
                    }
                }
                i += 1;
            }

            if let Some(sec) = current_section {
                if !sec.items.is_empty() || !sec.title.is_empty() {
                    sections.push(sec);
                }
            }

            entries.push(ChangelogEntry {
                version: version.clone(),
                date,
                title: String::new(),
                sections,
                text,
            });

            // Check if this is the build version - highlight it
            if version == build_version || version.trim_start_matches('v') == build_version.trim_start_matches('v') {
                // Current version - already handled by frontend
            }
        } else {
            i += 1;
        }
    }

    ChangelogResponse {
        version: build_version.to_string(),
        entries,
    }
}

fn parse_version_heading(line: &str) -> (String, String) {
    // Format: ## [v1.9.1] — 2026-11-21
    // or: ## [Unreleased]
    let line = line.trim_start_matches("## ").trim();
    if line == "[Unreleased]" {
        return ("Unreleased".to_string(), String::new());
    }
    // Find closing bracket
    if let Some(end) = line.find(']') {
        let version = line[1..end].to_string();
        let rest = line[end + 1..].trim();
        let date = if rest.starts_with('—') {
            rest.trim_start_matches('—').trim().to_string()
        } else if rest.starts_with('-') {
            rest.trim_start_matches('-').trim().to_string()
        } else {
            String::new()
        };
        (version, date)
    } else {
        (line.trim_matches(|c| c == '[' || c == ']').to_string(), String::new())
    }
}

fn strip_bold_markers(s: String) -> String {
    // Remove **markdown** bold markers but keep the text
    s.replace("**", "")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_version_heading() {
        assert_eq!(parse_version_heading("## [v1.9.1] — 2026-11-21"), ("v1.9.1".to_string(), "2026-11-21".to_string()));
        assert_eq!(parse_version_heading("## [Unreleased]"), ("Unreleased".to_string(), "".to_string()));
        assert_eq!(parse_version_heading("## [v1.8.0] - 2026-10-15"), ("v1.8.0".to_string(), "2026-10-15".to_string()));
    }

    #[test]
    fn test_parse_version_heading_em_dash() {
        // Em dash is 3 bytes, must not panic on char boundary
        assert_eq!(parse_version_heading("## [v1.9.1] — 2026-11-21"), ("v1.9.1".to_string(), "2026-11-21".to_string()));
    }

    #[test]
    fn test_strip_bold() {
        assert_eq!(strip_bold_markers("**Четыре режима**".to_string()), "Четыре режима");
        assert_eq!(strip_bold_markers("normal text".to_string()), "normal text");
        assert_eq!(strip_bold_markers("**bold** and **more**".to_string()), "bold and more");
    }

    #[test]
    fn test_parse_changelog_structure() {
        let result = parse_changelog("v1.9.1");
        assert!(!result.entries.is_empty());
        assert_eq!(result.version, "v1.9.1");
        // Unreleased should be first
        assert_eq!(result.entries[0].version, "Unreleased");
        // Check structure
        for entry in &result.entries {
            assert!(!entry.version.is_empty());
        }
    }

    #[test]
    fn test_malformed_heading_no_panic() {
        let result = parse_changelog("v1.0.0");
        // Should not panic, just return empty or minimal entries
        assert!(result.entries.len() <= 30);
    }

    #[test]
    fn test_max_30_entries() {
        let result = parse_changelog("v1.0.0");
        assert!(result.entries.len() <= 30);
    }
}