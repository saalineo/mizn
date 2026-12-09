use std::collections::VecDeque;

use iced::mouse;
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke, Text};
use iced::{Color, Point, Rectangle, Renderer, Size, Theme};

use crate::state::ThroughputSample;
use crate::utils::format_rate;

pub struct ThroughputGraph<'a> {
    pub history: &'a VecDeque<ThroughputSample>,
}

impl<'a, Message> canvas::Program<Message> for ThroughputGraph<'a> {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());

        let pad_left = 72.0_f32;
        let pad_right = 16.0_f32;
        let pad_top = 28.0_f32;
        let pad_bottom = 24.0_f32;

        let chart_w = (bounds.width - pad_left - pad_right).max(10.0);
        let chart_h = (bounds.height - pad_top - pad_bottom).max(10.0);

        // Background
        frame.fill_rectangle(
            Point::ORIGIN,
            bounds.size(),
            Color::from_rgb8(18, 22, 30),
        );

        let max_bps = self
            .history
            .iter()
            .flat_map(|s| [s.rx_bps, s.tx_bps])
            .max()
            .unwrap_or(1024)
            .max(1024);

        // Horizontal gridlines (4 divisions)
        let grid_color = Color::from_rgba8(70, 82, 102, 0.45);
        for i in 0..=4 {
            let frac = i as f32 / 4.0;
            let y = pad_top + chart_h * (1.0 - frac);
            let line = Path::line(
                Point::new(pad_left, y),
                Point::new(pad_left + chart_w, y),
            );
            frame.stroke(&line, Stroke::default().with_width(1.0).with_color(grid_color));

            let label_val = (max_bps as f64 * frac as f64) as u64;
            frame.fill_text(Text {
                content: format_rate(label_val),
                position: Point::new(6.0, y - 7.0),
                color: Color::from_rgb8(140, 155, 180),
                size: 11.0.into(),
                ..Text::default()
            });
        }

        // Chart border
        frame.stroke(
            &Path::rectangle(Point::new(pad_left, pad_top), Size::new(chart_w, chart_h)),
            Stroke::default()
                .with_width(1.0)
                .with_color(Color::from_rgb8(55, 65, 85)),
        );

        let n = self.history.len();
        if n >= 2 {
            let step_x = chart_w / (n - 1) as f32;

            let rx_path = Path::new(|b| {
                for (i, sample) in self.history.iter().enumerate() {
                    let x = pad_left + i as f32 * step_x;
                    let y = pad_top + chart_h * (1.0 - (sample.rx_bps as f32 / max_bps as f32).clamp(0.0, 1.0));
                    if i == 0 {
                        b.move_to(Point::new(x, y));
                    } else {
                        b.line_to(Point::new(x, y));
                    }
                }
            });

            let tx_path = Path::new(|b| {
                for (i, sample) in self.history.iter().enumerate() {
                    let x = pad_left + i as f32 * step_x;
                    let y = pad_top + chart_h * (1.0 - (sample.tx_bps as f32 / max_bps as f32).clamp(0.0, 1.0));
                    if i == 0 {
                        b.move_to(Point::new(x, y));
                    } else {
                        b.line_to(Point::new(x, y));
                    }
                }
            });

            frame.stroke(
                &rx_path,
                Stroke::default()
                    .with_width(2.0)
                    .with_color(Color::from_rgb8(56, 211, 153)),
            );
            frame.stroke(
                &tx_path,
                Stroke::default()
                    .with_width(2.0)
                    .with_color(Color::from_rgb8(245, 158, 11)),
            );
        }

        // Legend
        frame.fill_text(Text {
            content: "● RX".to_string(),
            position: Point::new(pad_left + 8.0, 6.0),
            color: Color::from_rgb8(56, 211, 153),
            size: 12.0.into(),
            ..Text::default()
        });
        frame.fill_text(Text {
            content: "● TX".to_string(),
            position: Point::new(pad_left + 58.0, 6.0),
            color: Color::from_rgb8(245, 158, 11),
            size: 12.0.into(),
            ..Text::default()
        });

        vec![frame.into_geometry()]
    }
}
