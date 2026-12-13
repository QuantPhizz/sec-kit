//! Agency branding shared by every client-facing renderer.
//!
//! Lives outside the `pdf` feature so the HTML report (which needs no PDF
//! dependency) can reuse the same parsing and color validation rules. `pdf`
//! re-exports these items, so existing `pdf::BrandConfig` paths keep working.

/// Agency branding loaded from `brand.toml`.
#[derive(Debug, Clone)]
pub struct BrandConfig {
    pub agency_name: String,
    pub client_name: String,
    pub engagement_id: String,
    pub primary_color: String,
    pub accent_color: String,
}

impl Default for BrandConfig {
    fn default() -> Self {
        Self {
            agency_name: "sec-kit".to_owned(),
            client_name: "Confidential".to_owned(),
            engagement_id: "N/A".to_owned(),
            primary_color: "#0F172A".to_owned(),
            accent_color: "#2563EB".to_owned(),
        }
    }
}

impl BrandConfig {
    /// Parse the minimal `brand.toml` subset used by the spec.
    pub fn parse_toml(text: &str) -> Self {
        let mut config = Self::default();
        for line in text.lines() {
            let line = strip_toml_comment(line).trim();
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim().trim_matches('"').trim_matches('\'').to_owned();
            match key.trim() {
                "agency_name" => config.agency_name = value,
                "client_name" => config.client_name = value,
                "engagement_id" => config.engagement_id = value,
                "primary_color" => {
                    config.primary_color = sanitize_hex_color(&value, "#0F172A");
                }
                "accent_color" => {
                    config.accent_color = sanitize_hex_color(&value, "#2563EB");
                }
                _ => {}
            }
        }
        config
    }
}

/// Strip `#` comments only outside single- or double-quoted values so hex colors
/// such as `accent_color = "#DC2626" # brand red` survive intact.
fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return &line[..idx],
            _ => {}
        }
    }
    line
}

/// Validate a 6-digit `#RRGGBB` hex color, returning `fallback` when invalid.
pub fn sanitize_hex_color(value: &str, fallback: &str) -> String {
    validate_color(value.trim()).unwrap_or_else(|()| fallback.to_owned())
}

pub(crate) fn validate_color(value: &str) -> Result<String, ()> {
    if value.len() == 7
        && value.starts_with('#')
        && value[1..].chars().all(|c| c.is_ascii_hexdigit())
    {
        Ok(value.to_ascii_uppercase())
    } else {
        Err(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_colors_are_validated_and_uppercased() {
        assert_eq!(sanitize_hex_color("#2563eb", "#000000"), "#2563EB");
        assert_eq!(sanitize_hex_color("  #DC2626  ", "#000000"), "#DC2626");
        for bad in ["red", "#FFF", "#GGGGGG", "javascript:alert(1)", ""] {
            assert_eq!(sanitize_hex_color(bad, "#0F172A"), "#0F172A", "{bad}");
        }
    }

    #[test]
    fn toml_parsing_keeps_hex_colors_that_follow_a_comment_marker() {
        let config = BrandConfig::parse_toml(
            "agency_name = \"Sunset Sec\"\nclient_name = 'Acme'\nengagement_id = \"ENG-7\"\naccent_color = \"#DC2626\" # brand red\n",
        );
        assert_eq!(config.agency_name, "Sunset Sec");
        assert_eq!(config.client_name, "Acme");
        assert_eq!(config.engagement_id, "ENG-7");
        assert_eq!(config.accent_color, "#DC2626");
    }

    #[test]
    fn an_invalid_color_in_the_file_falls_back_per_field() {
        let config =
            BrandConfig::parse_toml("primary_color = \"blue\"\naccent_color = \"#00FF00\"\n");
        assert_eq!(config.primary_color, "#0F172A");
        assert_eq!(config.accent_color, "#00FF00");
    }
}
