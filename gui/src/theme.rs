use iced::theme::palette::Extended;
use iced::widget::container;
use iced::{Border, Color, Theme};

pub fn rx_color(palette: &Extended) -> Color {
    palette.success.base.color
}

pub fn tx_color(palette: &Extended) -> Color {
    if palette.is_dark {
        Color::from_rgb8(245, 158, 11)
    } else {
        Color::from_rgb8(180, 83, 9)
    }
}

pub fn accent_color(palette: &Extended) -> Color {
    palette.primary.strong.color
}

pub fn danger_color(palette: &Extended) -> Color {
    palette.danger.base.color
}

pub fn muted_text(palette: &Extended) -> Color {
    Color {
        a: 0.68,
        ..palette.background.base.text
    }
}

pub fn panel_border(palette: &Extended) -> Color {
    Color {
        a: 0.55,
        ..palette.secondary.weak.color
    }
}

pub fn panel_style(theme: &Theme) -> container::Style {
    let palette = theme.extended_palette();
    container::Style {
        background: Some(palette.background.weak.color.into()),
        text_color: Some(palette.background.weak.text),
        border: Border {
            color: panel_border(palette),
            width: 1.0,
            radius: 8.0.into(),
        },
        ..Default::default()
    }
}
