use std::fmt;

use iced::font::{Family, Weight};
use iced::Font;

pub const UI_REGULAR_BYTES: &[u8] = include_bytes!("../../assets/fonts/OpenSans-Regular.ttf");
pub const UI_SEMIBOLD_BYTES: &[u8] = include_bytes!("../../assets/fonts/OpenSans-SemiBold.ttf");
pub const UI_BOLD_BYTES: &[u8] = include_bytes!("../../assets/fonts/OpenSans-Bold.ttf");

pub const FIRA_REGULAR_BYTES: &[u8] =
    include_bytes!("../../assets/fonts/FiraCodeNerdFontMono-Regular.ttf");
pub const FIRA_SEMIBOLD_BYTES: &[u8] =
    include_bytes!("../../assets/fonts/FiraCodeNerdFontMono-SemiBold.ttf");

pub const ADWAITA_REGULAR_BYTES: &[u8] =
    include_bytes!("../../assets/fonts/AdwaitaMono-Regular.ttf");
pub const ADWAITA_BOLD_BYTES: &[u8] = include_bytes!("../../assets/fonts/AdwaitaMono-Bold.ttf");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FontPreset {
    #[default]
    OpenSansFira,
    FiraCodeMono,
    AdwaitaMono,
    OpenSans,
    SystemSans,
}

impl FontPreset {
    pub const ALL: &'static [Self] = &[
        Self::OpenSansFira,
        Self::FiraCodeMono,
        Self::AdwaitaMono,
        Self::OpenSans,
        Self::SystemSans,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::OpenSansFira => "open-sans-fira",
            Self::FiraCodeMono => "firacode-mono",
            Self::AdwaitaMono => "adwaita-mono",
            Self::OpenSans => "open-sans",
            Self::SystemSans => "system-sans",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|p| p.key() == key.trim())
    }

    pub fn font_set(self) -> FontSet {
        match self {
            Self::OpenSansFira => FontSet {
                ui: Font::with_name("Open Sans"),
                ui_semibold: font_with_weight("Open Sans", Weight::Semibold),
                ui_bold: font_with_weight("Open Sans", Weight::Bold),
                mono: Font::with_name("FiraCode Nerd Font Mono"),
                mono_semibold: font_with_weight("FiraCode Nerd Font Mono", Weight::Semibold),
            },
            Self::FiraCodeMono => {
                let regular = Font::with_name("FiraCode Nerd Font Mono");
                let semibold = font_with_weight("FiraCode Nerd Font Mono", Weight::Semibold);
                FontSet {
                    ui: regular,
                    ui_semibold: semibold,
                    ui_bold: semibold,
                    mono: regular,
                    mono_semibold: semibold,
                }
            }
            Self::AdwaitaMono => {
                let regular = Font::with_name("Adwaita Mono");
                let bold = font_with_weight("Adwaita Mono", Weight::Bold);
                FontSet {
                    ui: regular,
                    ui_semibold: bold,
                    ui_bold: bold,
                    mono: regular,
                    mono_semibold: bold,
                }
            }
            Self::OpenSans => {
                let regular = Font::with_name("Open Sans");
                let semibold = font_with_weight("Open Sans", Weight::Semibold);
                let bold = font_with_weight("Open Sans", Weight::Bold);
                FontSet {
                    ui: regular,
                    ui_semibold: semibold,
                    ui_bold: bold,
                    mono: regular,
                    mono_semibold: semibold,
                }
            }
            Self::SystemSans => FontSet {
                ui: Font::DEFAULT,
                ui_semibold: Font {
                    weight: Weight::Semibold,
                    ..Font::DEFAULT
                },
                ui_bold: Font {
                    weight: Weight::Bold,
                    ..Font::DEFAULT
                },
                mono: Font::MONOSPACE,
                mono_semibold: Font {
                    weight: Weight::Semibold,
                    ..Font::MONOSPACE
                },
            },
        }
    }
}

impl fmt::Display for FontPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenSansFira => write!(f, "Open Sans + FiraCode"),
            Self::FiraCodeMono => write!(f, "FiraCode Mono"),
            Self::AdwaitaMono => write!(f, "Adwaita Mono"),
            Self::OpenSans => write!(f, "Open Sans"),
            Self::SystemSans => write!(f, "System Default"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FontSet {
    pub ui: Font,
    pub ui_semibold: Font,
    pub ui_bold: Font,
    pub mono: Font,
    pub mono_semibold: Font,
}

const fn font_with_weight(name: &'static str, weight: Weight) -> Font {
    Font {
        family: Family::Name(name),
        weight,
        ..Font::DEFAULT
    }
}
