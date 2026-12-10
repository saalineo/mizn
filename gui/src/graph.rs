use std::collections::VecDeque;
use std::f32::consts::{FRAC_PI_2, TAU};

use iced::mouse;
use iced::theme::palette::Extended;
use iced::widget::canvas::path::Arc;
use iced::widget::canvas::{
    self, gradient, Frame, Geometry, LineCap, LineDash, Path, Stroke, Text,
};
use iced::{Color, Point, Radians, Rectangle, Renderer, Size, Theme};
use mizn_common::ipc::IpcState;

use crate::fonts::FontSet;
use crate::state::{GraphType, ThroughputSample};
use crate::theme::{accent_color, muted_text, panel_border, rx_color, tx_color};
use crate::utils::{format_bytes, format_rate};

pub struct ThroughputGraph<'a> {
    pub history: &'a VecDeque<ThroughputSample>,
    pub telemetry: &'a IpcState,
    pub graph_type: GraphType,
    pub fonts: FontSet,
    pub font_size: f32,
}

struct PlotMetrics {
    pad_left: f32,
    pad_top: f32,
    chart_w: f32,
    chart_h: f32,
    axis_size: f32,
}

impl<'a, Message> canvas::Program<Message> for ThroughputGraph<'a> {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        theme: &Theme,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let palette = theme.extended_palette();

        frame.fill_rectangle(Point::ORIGIN, bounds.size(), palette.background.base.color);

        match self.graph_type {
            GraphType::TopTalkers => self.draw_top_talkers(&mut frame, palette, bounds),
            GraphType::ProtocolSplit => self.draw_protocol_split(&mut frame, palette, bounds),
            _ => self.draw_time_series(&mut frame, palette, bounds, cursor),
        }

        vec![frame.into_geometry()]
    }
}

impl<'a> ThroughputGraph<'a> {
    fn plot_metrics(&self, bounds: Rectangle) -> PlotMetrics {
        let pad_left = (self.font_size * 7.2).max(80.0);
        let pad_right = 16.0_f32;
        let pad_top = (self.font_size + 16.0).max(26.0);
        let pad_bottom = 24.0_f32;

        PlotMetrics {
            pad_left,
            pad_top,
            chart_w: (bounds.width - pad_left - pad_right).max(10.0),
            chart_h: (bounds.height - pad_top - pad_bottom).max(10.0),
            axis_size: (self.font_size - 1.0).max(9.5),
        }
    }

    fn draw_time_series(
        &self,
        frame: &mut Frame,
        palette: &Extended,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) {
        let m = self.plot_metrics(bounds);
        let rx = rx_color(palette);
        let tx = tx_color(palette);
        let muted = muted_text(palette);
        let border = panel_border(palette);

        let max_bps = match self.graph_type {
            GraphType::Stacked => self
                .history
                .iter()
                .map(|s| s.rx_bps.saturating_add(s.tx_bps))
                .max()
                .unwrap_or(1024)
                .max(1024),
            _ => self
                .history
                .iter()
                .flat_map(|s| [s.rx_bps, s.tx_bps])
                .max()
                .unwrap_or(1024)
                .max(1024),
        };

        let grid_color = Color { a: 0.35, ..border };
        let mirrored = self.graph_type == GraphType::Mirrored;

        for i in 0..=4 {
            let frac = i as f32 / 4.0;
            let y = m.pad_top + m.chart_h * (1.0 - frac);
            let line = Path::line(Point::new(m.pad_left, y), Point::new(m.pad_left + m.chart_w, y));
            frame.stroke(&line, Stroke::default().with_width(1.0).with_color(grid_color));

            let label_val = if mirrored {
                let centered = (frac - 0.5).abs() * 2.0;
                (max_bps as f64 * centered as f64) as u64
            } else {
                (max_bps as f64 * frac as f64) as u64
            };
            frame.fill_text(Text {
                content: format_rate(label_val),
                position: Point::new(6.0, y - m.axis_size * 0.6),
                color: muted,
                size: m.axis_size.into(),
                font: self.fonts.mono,
                ..Text::default()
            });
        }

        if mirrored {
            let mid_y = m.pad_top + m.chart_h * 0.5;
            frame.stroke(
                &Path::line(Point::new(m.pad_left, mid_y), Point::new(m.pad_left + m.chart_w, mid_y)),
                Stroke::default().with_width(1.2).with_color(border),
            );
        }

        frame.stroke(
            &Path::rectangle(Point::new(m.pad_left, m.pad_top), Size::new(m.chart_w, m.chart_h)),
            Stroke::default().with_width(1.0).with_color(border),
        );

        let n = self.history.len();
        if n >= 2 {
            let step_x = m.chart_w / (n - 1) as f32;
            let base_y = m.pad_top + m.chart_h;

            let rx_pts: Vec<Point> = self
                .history
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    let x = m.pad_left + i as f32 * step_x;
                    let norm = (s.rx_bps as f32 / max_bps as f32).clamp(0.0, 1.0);
                    let y = if mirrored {
                        m.pad_top + m.chart_h * 0.5 * (1.0 - norm)
                    } else {
                        m.pad_top + m.chart_h * (1.0 - norm)
                    };
                    Point::new(x, y)
                })
                .collect();

            let tx_pts: Vec<Point> = self
                .history
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    let x = m.pad_left + i as f32 * step_x;
                    let y = match self.graph_type {
                        GraphType::Mirrored => {
                            let norm = (s.tx_bps as f32 / max_bps as f32).clamp(0.0, 1.0);
                            m.pad_top + m.chart_h * 0.5 * (1.0 + norm)
                        }
                        GraphType::Stacked => {
                            let total = s.rx_bps.saturating_add(s.tx_bps);
                            let norm = (total as f32 / max_bps as f32).clamp(0.0, 1.0);
                            m.pad_top + m.chart_h * (1.0 - norm)
                        }
                        _ => {
                            let norm = (s.tx_bps as f32 / max_bps as f32).clamp(0.0, 1.0);
                            m.pad_top + m.chart_h * (1.0 - norm)
                        }
                    };
                    Point::new(x, y)
                })
                .collect();

            match self.graph_type {
                GraphType::Line => {
                    draw_polyline(frame, &rx_pts, rx, 2.0);
                    draw_polyline(frame, &tx_pts, tx, 2.0);
                }
                GraphType::Area => {
                    draw_area_fill(frame, &rx_pts, base_y, m.pad_top, rx, 0.30);
                    draw_area_fill(frame, &tx_pts, base_y, m.pad_top, tx, 0.24);
                    draw_polyline(frame, &rx_pts, rx, 2.0);
                    draw_polyline(frame, &tx_pts, tx, 2.0);
                }
                GraphType::Smooth => {
                    let rx_curve = smooth_path(&rx_pts, m.pad_top, base_y);
                    let tx_curve = smooth_path(&tx_pts, m.pad_top, base_y);
                    let rx_fill = smooth_area_path(&rx_pts, base_y, m.pad_top, base_y);
                    let tx_fill = smooth_area_path(&tx_pts, base_y, m.pad_top, base_y);
                    frame.fill(&rx_fill, vertical_fade(m.pad_top, base_y, rx, 0.30));
                    frame.fill(&tx_fill, vertical_fade(m.pad_top, base_y, tx, 0.24));
                    frame.stroke(&rx_curve, Stroke::default().with_width(2.0).with_color(rx));
                    frame.stroke(&tx_curve, Stroke::default().with_width(2.0).with_color(tx));
                }
                GraphType::Mirrored => {
                    let mid_y = m.pad_top + m.chart_h * 0.5;
                    draw_area_fill(frame, &rx_pts, mid_y, m.pad_top, rx, 0.32);
                    draw_area_fill(frame, &tx_pts, mid_y, base_y, tx, 0.32);
                    draw_polyline(frame, &rx_pts, rx, 2.0);
                    draw_polyline(frame, &tx_pts, tx, 2.0);
                }
                GraphType::Stacked => {
                    let top_band = band_fill_path(&tx_pts, &rx_pts);
                    frame.fill(&top_band, vertical_fade(m.pad_top, base_y, tx, 0.35));
                    draw_area_fill(frame, &rx_pts, base_y, m.pad_top, rx, 0.35);
                    draw_polyline(frame, &rx_pts, rx, 2.0);
                    draw_polyline(frame, &tx_pts, tx, 2.0);
                }
                GraphType::Bars => {
                    let slot_w = (m.chart_w / n as f32).max(2.0);
                    let bar_w = (slot_w * 0.38).max(1.2);
                    let gap = (slot_w * 0.08).max(0.5);
                    for i in 0..n {
                        let x0 = m.pad_left + i as f32 * (m.chart_w / n as f32);
                        let rx_h = (base_y - rx_pts[i].y).max(0.0);
                        let tx_h = (base_y - tx_pts[i].y).max(0.0);
                        if rx_h > 0.5 {
                            frame.fill_rectangle(
                                Point::new(x0, rx_pts[i].y),
                                Size::new(bar_w, rx_h),
                                Color { a: 0.85, ..rx },
                            );
                        }
                        if tx_h > 0.5 {
                            frame.fill_rectangle(
                                Point::new(x0 + bar_w + gap, tx_pts[i].y),
                                Size::new(bar_w, tx_h),
                                Color { a: 0.85, ..tx },
                            );
                        }
                    }
                }
                GraphType::Step => {
                    let rx_step = step_path(&rx_pts);
                    let tx_step = step_path(&tx_pts);
                    let rx_fill = step_area_path(&rx_pts, base_y);
                    let tx_fill = step_area_path(&tx_pts, base_y);
                    frame.fill(&rx_fill, vertical_fade(m.pad_top, base_y, rx, 0.22));
                    frame.fill(&tx_fill, vertical_fade(m.pad_top, base_y, tx, 0.18));
                    frame.stroke(&rx_step, Stroke::default().with_width(2.0).with_color(rx));
                    frame.stroke(&tx_step, Stroke::default().with_width(2.0).with_color(tx));
                }
                GraphType::TopTalkers | GraphType::ProtocolSplit => {}
            }

            // Peak hold dashed guide on non-mirrored charts
            if !mirrored {
                let window_peak = self
                    .history
                    .iter()
                    .map(|s| match self.graph_type {
                        GraphType::Stacked => s.rx_bps.saturating_add(s.tx_bps),
                        _ => s.rx_bps.max(s.tx_bps),
                    })
                    .max()
                    .unwrap_or(0);
                if window_peak > 0 {
                    let peak_norm = (window_peak as f32 / max_bps as f32).clamp(0.0, 1.0);
                    let peak_y = m.pad_top + m.chart_h * (1.0 - peak_norm);
                    frame.stroke(
                        &Path::line(
                            Point::new(m.pad_left, peak_y),
                            Point::new(m.pad_left + m.chart_w, peak_y),
                        ),
                        Stroke {
                            style: canvas::Style::Solid(Color { a: 0.45, ..accent_color(palette) }),
                            width: 1.0,
                            line_dash: LineDash {
                                segments: &[4.0, 4.0],
                                offset: 0,
                            },
                            ..Default::default()
                        },
                    );
                }
            }

            // Interactive hover crosshair & tooltip
            if let Some(pos) = cursor.position_in(bounds) {
                if pos.x >= m.pad_left
                    && pos.x <= m.pad_left + m.chart_w
                    && pos.y >= m.pad_top
                    && pos.y <= base_y
                {
                    let idx = (((pos.x - m.pad_left) / m.chart_w) * (n - 1) as f32)
                        .round()
                        .clamp(0.0, (n - 1) as f32) as usize;
                    let sample = self.history[idx];
                    let snap_x = rx_pts[idx].x;

                    frame.stroke(
                        &Path::line(Point::new(snap_x, m.pad_top), Point::new(snap_x, base_y)),
                        Stroke::default()
                            .with_width(1.0)
                            .with_color(Color { a: 0.65, ..palette.background.base.text }),
                    );
                    frame.fill(&Path::circle(rx_pts[idx], 3.5), rx);
                    frame.fill(&Path::circle(tx_pts[idx], 3.5), tx);

                    let age_s = n - 1 - idx;
                    let tip = format!(
                        "-{}s  RX {}  TX {}",
                        age_s,
                        format_rate(sample.rx_bps),
                        format_rate(sample.tx_bps)
                    );
                    let tip_w = (tip.len() as f32 * m.axis_size * 0.62 + 16.0).min(m.chart_w);
                    let tip_h = m.axis_size + 10.0;
                    let tip_x = (snap_x + 8.0).min(m.pad_left + m.chart_w - tip_w);
                    let tip_y = (m.pad_top + 6.0).max(pos.y - tip_h - 8.0);

                    frame.fill_rectangle(
                        Point::new(tip_x, tip_y),
                        Size::new(tip_w, tip_h),
                        Color { a: 0.92, ..palette.background.weak.color },
                    );
                    frame.stroke(
                        &Path::rectangle(Point::new(tip_x, tip_y), Size::new(tip_w, tip_h)),
                        Stroke::default().with_width(1.0).with_color(border),
                    );
                    frame.fill_text(Text {
                        content: tip,
                        position: Point::new(tip_x + 8.0, tip_y + 4.0),
                        color: palette.background.base.text,
                        size: m.axis_size.into(),
                        font: self.fonts.mono_semibold,
                        ..Text::default()
                    });
                }
            }
        } else {
            frame.fill_text(Text {
                content: "Collecting telemetry samples...".to_string(),
                position: Point::new(m.pad_left + 12.0, m.pad_top + 14.0),
                color: muted,
                size: self.font_size.into(),
                font: self.fonts.ui,
                ..Text::default()
            });
        }

        // Legend & X-axis window markers
        frame.fill_text(Text {
            content: "● RX".to_string(),
            position: Point::new(m.pad_left + 8.0, 6.0),
            color: rx,
            size: self.font_size.into(),
            font: self.fonts.mono_semibold,
            ..Text::default()
        });
        frame.fill_text(Text {
            content: "● TX".to_string(),
            position: Point::new(m.pad_left + self.font_size * 5.6, 6.0),
            color: tx,
            size: self.font_size.into(),
            font: self.fonts.mono_semibold,
            ..Text::default()
        });
        if self.telemetry.global_peak_throughput_bytes_per_second > 0 {
            let peak_txt = format!(
                "Peak: {}",
                format_rate(self.telemetry.global_peak_throughput_bytes_per_second)
            );
            frame.fill_text(Text {
                content: peak_txt,
                position: Point::new(m.pad_left + self.font_size * 11.5, 6.0),
                color: muted,
                size: m.axis_size.into(),
                font: self.fonts.mono,
                ..Text::default()
            });
        }

        frame.fill_text(Text {
            content: format!("-{}s", n.saturating_sub(1)),
            position: Point::new(m.pad_left, m.pad_top + m.chart_h + 6.0),
            color: muted,
            size: m.axis_size.into(),
            font: self.fonts.mono,
            ..Text::default()
        });
        frame.fill_text(Text {
            content: "now".to_string(),
            position: Point::new(m.pad_left + m.chart_w - 24.0, m.pad_top + m.chart_h + 6.0),
            color: muted,
            size: m.axis_size.into(),
            font: self.fonts.mono,
            ..Text::default()
        });
    }

    fn draw_top_talkers(&self, frame: &mut Frame, palette: &Extended, bounds: Rectangle) {
        let rx = rx_color(palette);
        let tx = tx_color(palette);
        let muted = muted_text(palette);
        let border = panel_border(palette);
        let text_color = palette.background.base.text;
        let label_size = self.font_size.max(10.0);

        let mut procs: Vec<_> = self.telemetry.active_process_telemetry.values().collect();
        let any_live_rate = procs.iter().any(|p| {
            p.reception_rate_bytes_per_second + p.transmission_rate_bytes_per_second > 0
        });

        procs.sort_by(|a, b| {
            let av = if any_live_rate {
                a.reception_rate_bytes_per_second + a.transmission_rate_bytes_per_second
            } else {
                a.cumulative_bytes_received + a.cumulative_bytes_transmitted
            };
            let bv = if any_live_rate {
                b.reception_rate_bytes_per_second + b.transmission_rate_bytes_per_second
            } else {
                b.cumulative_bytes_received + b.cumulative_bytes_transmitted
            };
            bv.cmp(&av)
        });
        procs.truncate(8);

        frame.fill_text(Text {
            content: "● RX".to_string(),
            position: Point::new(14.0, 6.0),
            color: rx,
            size: label_size.into(),
            font: self.fonts.mono_semibold,
            ..Text::default()
        });
        frame.fill_text(Text {
            content: "● TX".to_string(),
            position: Point::new(14.0 + label_size * 5.0, 6.0),
            color: tx,
            size: label_size.into(),
            font: self.fonts.mono_semibold,
            ..Text::default()
        });
        frame.fill_text(Text {
            content: if any_live_rate {
                "Scale: live B/s"
            } else {
                "Scale: cumulative bytes"
            }
            .to_string(),
            position: Point::new(14.0 + label_size * 10.5, 6.0),
            color: muted,
            size: (label_size - 1.0).max(9.5).into(),
            font: self.fonts.mono,
            ..Text::default()
        });

        if procs.is_empty() {
            frame.fill_text(Text {
                content: "Waiting for active process telemetry...".to_string(),
                position: Point::new(16.0, 42.0),
                color: muted,
                size: label_size.into(),
                font: self.fonts.ui,
                ..Text::default()
            });
            return;
        }

        let max_val = procs
            .iter()
            .map(|p| {
                if any_live_rate {
                    p.reception_rate_bytes_per_second + p.transmission_rate_bytes_per_second
                } else {
                    p.cumulative_bytes_received + p.cumulative_bytes_transmitted
                }
            })
            .max()
            .unwrap_or(1)
            .max(1);

        let name_w = (bounds.width * 0.25).clamp(100.0, 170.0);
        let value_w = (label_size * 8.5).max(86.0);
        let bar_x = 14.0 + name_w + 10.0;
        let bar_max_w = (bounds.width - bar_x - value_w - 18.0).max(40.0);
        let top = 34.0;
        let row_h = ((bounds.height - top - 12.0) / procs.len() as f32).clamp(20.0, 38.0);
        let bar_h = (row_h * 0.56).clamp(10.0, 20.0);

        for (i, p) in procs.iter().enumerate() {
            let y = top + i as f32 * row_h;
            let (rx_v, tx_v) = if any_live_rate {
                (
                    p.reception_rate_bytes_per_second,
                    p.transmission_rate_bytes_per_second,
                )
            } else {
                (p.cumulative_bytes_received, p.cumulative_bytes_transmitted)
            };
            let total_v = rx_v + tx_v;

            let mut name = p.process_nomenclature.clone();
            if name.len() > 18 {
                name.truncate(17);
                name.push('…');
            }

            frame.fill_text(Text {
                content: name,
                position: Point::new(14.0, y + (row_h - label_size) * 0.35),
                color: text_color,
                size: label_size.into(),
                font: self.fonts.ui_semibold,
                ..Text::default()
            });

            let bar_y = y + (row_h - bar_h) * 0.45;
            frame.fill_rectangle(
                Point::new(bar_x, bar_y),
                Size::new(bar_max_w, bar_h),
                Color { a: 0.25, ..border },
            );

            let rx_w = bar_max_w * (rx_v as f32 / max_val as f32).clamp(0.0, 1.0);
            let tx_w = bar_max_w * (tx_v as f32 / max_val as f32).clamp(0.0, 1.0);
            if rx_w > 0.5 {
                frame.fill_rectangle(Point::new(bar_x, bar_y), Size::new(rx_w, bar_h), rx);
            }
            if tx_w > 0.5 {
                frame.fill_rectangle(Point::new(bar_x + rx_w, bar_y), Size::new(tx_w, bar_h), tx);
            }

            let val_text = if any_live_rate {
                format_rate(total_v)
            } else {
                format_bytes(total_v)
            };
            frame.fill_text(Text {
                content: val_text,
                position: Point::new(bar_x + bar_max_w + 10.0, y + (row_h - label_size) * 0.35),
                color: muted,
                size: (label_size - 0.5).max(9.5).into(),
                font: self.fonts.mono,
                ..Text::default()
            });
        }
    }

    fn draw_protocol_split(&self, frame: &mut Frame, palette: &Extended, bounds: Rectangle) {
        let tcp_color = accent_color(palette);
        let udp_color = tx_color(palette);
        let rx = rx_color(palette);
        let border = panel_border(palette);
        let text_color = palette.background.base.text;
        let label_size = self.font_size.max(10.0);

        let proc_total: u64 = self
            .telemetry
            .active_process_telemetry
            .values()
            .map(|p| p.cumulative_bytes_received.saturating_add(p.cumulative_bytes_transmitted))
            .sum();
        let agg_total = self
            .telemetry
            .aggregate_cumulative_bytes_received
            .saturating_add(self.telemetry.aggregate_cumulative_bytes_transmitted);
        let total_bytes = proc_total.max(agg_total);

        let udp_bytes: u64 = self
            .telemetry
            .active_process_telemetry
            .values()
            .map(|p| p.cumulative_bytes_udp)
            .sum::<u64>()
            .min(total_bytes);
        let tcp_other_bytes = total_bytes.saturating_sub(udp_bytes);

        let radius = (bounds.height.min(bounds.width * 0.45) * 0.33).clamp(32.0, 96.0);
        let ring_w = (radius * 0.28).clamp(10.0, 24.0);
        let center = Point::new(16.0 + radius + ring_w, bounds.height * 0.52);

        // Background track ring
        frame.stroke(
            &Path::circle(center, radius),
            Stroke::default().with_width(ring_w).with_color(Color { a: 0.25, ..border }),
        );

        if total_bytes > 0 {
            let tcp_frac = tcp_other_bytes as f32 / total_bytes as f32;
            let start = -FRAC_PI_2;
            let tcp_sweep = tcp_frac * TAU;

            if tcp_sweep > 0.01 {
                let tcp_arc = Path::new(|b| {
                    b.arc(Arc {
                        center,
                        radius,
                        start_angle: Radians(start),
                        end_angle: Radians(start + tcp_sweep),
                    });
                });
                frame.stroke(
                    &tcp_arc,
                    Stroke::default()
                        .with_width(ring_w)
                        .with_line_cap(LineCap::Butt)
                        .with_color(tcp_color),
                );
            }

            if tcp_frac < 0.999 {
                let udp_arc = Path::new(|b| {
                    b.arc(Arc {
                        center,
                        radius,
                        start_angle: Radians(start + tcp_sweep),
                        end_angle: Radians(start + TAU),
                    });
                });
                frame.stroke(
                    &udp_arc,
                    Stroke::default()
                        .with_width(ring_w)
                        .with_line_cap(LineCap::Butt)
                        .with_color(udp_color),
                );
            }
        }

        let center_text = if total_bytes > 0 {
            format_bytes(total_bytes)
        } else {
            "0 B".to_string()
        };
        frame.fill_text(Text {
            content: center_text,
            position: Point::new(center.x - radius * 0.52, center.y - label_size * 0.6),
            color: text_color,
            size: label_size.into(),
            font: self.fonts.mono_semibold,
            ..Text::default()
        });

        let info_x = center.x + radius + ring_w + 26.0;
        let bar_w = (bounds.width - info_x - 20.0).max(80.0);
        let top_y = (bounds.height * 0.22).max(20.0);
        let tcp_pct = if total_bytes > 0 {
            (tcp_other_bytes as f64 / total_bytes as f64) * 100.0
        } else {
            0.0
        };
        let udp_pct = if total_bytes > 0 {
            (udp_bytes as f64 / total_bytes as f64) * 100.0
        } else {
            0.0
        };

        let items = [
            (
                format!("● TCP / Other  {:>5.1}%  ({})", tcp_pct, format_bytes(tcp_other_bytes)),
                tcp_pct as f32 / 100.0,
                tcp_color,
            ),
            (
                format!("● UDP          {:>5.1}%  ({})", udp_pct, format_bytes(udp_bytes)),
                udp_pct as f32 / 100.0,
                udp_color,
            ),
        ];

        for (idx, (label, frac, color)) in items.iter().enumerate() {
            let y = top_y + idx as f32 * (label_size * 3.0 + 12.0);
            frame.fill_text(Text {
                content: label.clone(),
                position: Point::new(info_x, y),
                color: *color,
                size: label_size.into(),
                font: self.fonts.mono_semibold,
                ..Text::default()
            });
            let track_y = y + label_size + 6.0;
            frame.fill_rectangle(
                Point::new(info_x, track_y),
                Size::new(bar_w, 8.0),
                Color { a: 0.25, ..border },
            );
            if *frac > 0.0 {
                frame.fill_rectangle(
                    Point::new(info_x, track_y),
                    Size::new(bar_w * frac.clamp(0.0, 1.0), 8.0),
                    *color,
                );
            }
        }

        let dir_y = top_y + 2.0 * (label_size * 3.0 + 12.0) + 6.0;
        frame.fill_text(Text {
            content: format!(
                "RX Total: {}   TX Total: {}",
                format_bytes(self.telemetry.aggregate_cumulative_bytes_received),
                format_bytes(self.telemetry.aggregate_cumulative_bytes_transmitted),
            ),
            position: Point::new(info_x, dir_y),
            color: rx,
            size: (label_size - 0.5).max(9.5).into(),
            font: self.fonts.mono,
            ..Text::default()
        });
    }
}

fn draw_polyline(frame: &mut Frame, pts: &[Point], color: Color, width: f32) {
    let path = Path::new(|b| {
        for (i, &pt) in pts.iter().enumerate() {
            if i == 0 {
                b.move_to(pt);
            } else {
                b.line_to(pt);
            }
        }
    });
    frame.stroke(&path, Stroke::default().with_width(width).with_color(color));
}

fn vertical_fade(top_y: f32, bottom_y: f32, color: Color, alpha: f32) -> gradient::Linear {
    gradient::Linear::new(Point::new(0.0, top_y), Point::new(0.0, bottom_y))
        .add_stop(0.0, Color { a: alpha, ..color })
        .add_stop(1.0, Color { a: 0.03, ..color })
}

fn draw_area_fill(
    frame: &mut Frame,
    pts: &[Point],
    baseline_y: f32,
    grad_top_y: f32,
    color: Color,
    alpha: f32,
) {
    let area = Path::new(|b| {
        b.move_to(Point::new(pts[0].x, baseline_y));
        for &pt in pts {
            b.line_to(pt);
        }
        b.line_to(Point::new(pts[pts.len() - 1].x, baseline_y));
        b.close();
    });
    frame.fill(&area, vertical_fade(grad_top_y, baseline_y, color, alpha));
}

fn band_fill_path(top_pts: &[Point], bottom_pts: &[Point]) -> Path {
    Path::new(|b| {
        b.move_to(top_pts[0]);
        for &pt in &top_pts[1..] {
            b.line_to(pt);
        }
        for &pt in bottom_pts.iter().rev() {
            b.line_to(pt);
        }
        b.close();
    })
}

fn push_smooth_segments(b: &mut canvas::path::Builder, pts: &[Point], min_y: f32, max_y: f32) {
    for i in 0..pts.len() - 1 {
        let p0 = if i == 0 { pts[0] } else { pts[i - 1] };
        let p1 = pts[i];
        let p2 = pts[i + 1];
        let p3 = if i + 2 < pts.len() { pts[i + 2] } else { pts[i + 1] };

        let c1 = Point::new(
            p1.x + (p2.x - p0.x) / 6.0,
            (p1.y + (p2.y - p0.y) / 6.0).clamp(min_y, max_y),
        );
        let c2 = Point::new(
            p2.x - (p3.x - p1.x) / 6.0,
            (p2.y - (p3.y - p1.y) / 6.0).clamp(min_y, max_y),
        );
        b.bezier_curve_to(c1, c2, p2);
    }
}

fn smooth_path(pts: &[Point], min_y: f32, max_y: f32) -> Path {
    Path::new(|b| {
        b.move_to(pts[0]);
        push_smooth_segments(b, pts, min_y, max_y);
    })
}

fn smooth_area_path(pts: &[Point], baseline_y: f32, min_y: f32, max_y: f32) -> Path {
    Path::new(|b| {
        b.move_to(Point::new(pts[0].x, baseline_y));
        b.line_to(pts[0]);
        push_smooth_segments(b, pts, min_y, max_y);
        b.line_to(Point::new(pts[pts.len() - 1].x, baseline_y));
        b.close();
    })
}

fn step_path(pts: &[Point]) -> Path {
    Path::new(|b| {
        b.move_to(pts[0]);
        for i in 1..pts.len() {
            b.line_to(Point::new(pts[i].x, pts[i - 1].y));
            b.line_to(pts[i]);
        }
    })
}

fn step_area_path(pts: &[Point], baseline_y: f32) -> Path {
    Path::new(|b| {
        b.move_to(Point::new(pts[0].x, baseline_y));
        b.line_to(pts[0]);
        for i in 1..pts.len() {
            b.line_to(Point::new(pts[i].x, pts[i - 1].y));
            b.line_to(pts[i]);
        }
        b.line_to(Point::new(pts[pts.len() - 1].x, baseline_y));
        b.close();
    })
}
