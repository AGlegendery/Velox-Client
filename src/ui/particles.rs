use gtk4::cairo;
use gtk4::glib;
use gtk4::prelude::*;
use gtk4::DrawingArea;
use rand::Rng;
use std::cell::RefCell;
use std::rc::Rc;

use crate::ui::themes::ParticlePalette;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ParticleMode {
    /// Disconnected: subtle micro-particles rest completely stationary.
    Idle,
    /// Connecting: particles stream rapidly in one cohesive direction.
    Connecting,
    /// Connected: the exact same particles smoothly decelerate into a calmer steady flow,
    /// scaled proportionally by live connection speed (`speed_factor`).
    Connected { speed_factor: f64 },
    /// Connected with very low speed: particles slow to a sluggish crawl + amber tint.
    LowSpeed,
    /// VPN active but 0 speed / internet dropped: forward motion collapses + subtle stall jitter.
    StalledReconnecting,
    /// Disconnected transition: radial outward scatter burst ("پخش بشن") damping smoothly to Idle.
    DisconnectScatter { remaining_s: f64 },
}

#[derive(Debug, Clone)]
struct Particle {
    x: f64,
    y: f64,
    vx: f64,
    vy: f64,
    radius: f64,
    depth: f64,
    alpha: f64,
    phase: f64,
}

struct ParticleSim {
    particles: Vec<Particle>,
    mode: ParticleMode,
    palette: ParticlePalette,
    rtl: bool,
    width: f64,
    height: f64,
    last_frame_us: Option<i64>,
    current_color: (f64, f64, f64),
    initialized: bool,
}

impl ParticleSim {
    fn new(palette: ParticlePalette) -> Self {
        Self {
            particles: Vec::new(),
            mode: ParticleMode::Idle,
            palette,
            rtl: false,
            width: 600.0,
            height: 150.0,
            last_frame_us: None,
            current_color: palette.idle,
            initialized: false,
        }
    }

    fn ensure_particles(&mut self, w: f64, h: f64) {
        if w < 10.0 || h < 10.0 {
            return;
        }
        if !self.initialized {
            self.width = w;
            self.height = h;
            self.initialized = true;
            let mut rng = rand::thread_rng();
            let count = 64;
            self.particles.clear();
            let cols = 16;
            let rows = 4;
            for i in 0..count {
                let col = i % cols;
                let row = (i / cols) % rows;
                let cell_w = w / cols as f64;
                let cell_h = h / rows as f64;
                let x = (col as f64 + rng.gen_range(0.10..0.90)) * cell_w;
                let y = (row as f64 + rng.gen_range(0.12..0.88)) * cell_h;
                let depth = rng.gen_range(0.32..1.0);
                // Delicate "زیر زیر" micro-particles (1.05px to 2.35px)
                self.particles.push(Particle {
                    x,
                    y,
                    vx: 0.0,
                    vy: 0.0,
                    radius: 1.05 + depth * 1.30,
                    depth,
                    alpha: 0.16 + depth * 0.38,
                    phase: rng.gen_range(0.0..std::f64::consts::TAU),
                });
            }
        } else if (w - self.width).abs() > 2.0 || (h - self.height).abs() > 2.0 {
            let sx = w / self.width.max(1.0);
            let sy = h / self.height.max(1.0);
            for p in &mut self.particles {
                p.x = (p.x * sx).clamp(2.0, w - 2.0);
                p.y = (p.y * sy).clamp(2.0, h - 2.0);
            }
            self.width = w;
            self.height = h;
        }
    }

    fn set_mode(&mut self, next: ParticleMode) {
        let mut rng = rand::thread_rng();

        match next {
            ParticleMode::DisconnectScatter { .. } => {
                // "وقتی قطع شد پخش بشن":
                // Radial outward scatter burst from card center, damping gently to rest!
                let cx = self.width * 0.5;
                let cy = self.height * 0.5;
                for p in &mut self.particles {
                    let dx = p.x - cx;
                    let dy = p.y - cy;
                    let base_angle = if dx.hypot(dy) < 4.0 {
                        rng.gen_range(0.0..std::f64::consts::TAU)
                    } else {
                        dy.atan2(dx) + rng.gen_range(-0.45..0.45)
                    };
                    let speed = (155.0 + p.depth * 220.0) * rng.gen_range(0.75..1.25);
                    p.vx = base_angle.cos() * speed;
                    p.vy = base_angle.sin() * speed;
                }
            }
            ParticleMode::Idle => {
                for p in &mut self.particles {
                    p.vx = 0.0;
                    p.vy = 0.0;
                }
            }
            // Connecting, Connected, LowSpeed, StalledReconnecting:
            // Preserve every particle's exact position and velocity so transitions are
            // 100% continuous — the exact same particles smoothly speed up or slow down!
            _ => {}
        }
        self.mode = next;
    }

    fn target_color(&self) -> (f64, f64, f64) {
        match self.mode {
            ParticleMode::Idle => self.palette.idle,
            ParticleMode::Connecting => self.palette.connecting,
            ParticleMode::Connected { .. } => self.palette.connected,
            ParticleMode::LowSpeed => self.palette.low_speed,
            ParticleMode::StalledReconnecting => self.palette.stalled,
            ParticleMode::DisconnectScatter { .. } => self.palette.scatter,
        }
    }

    fn step(&mut self, dt: f64) {
        let dt = dt.clamp(0.001, 0.05);
        let dir = if self.rtl { -1.0 } else { 1.0 };

        let tc = self.target_color();
        let blend = (dt * 6.5).min(1.0);
        self.current_color.0 += (tc.0 - self.current_color.0) * blend;
        self.current_color.1 += (tc.1 - self.current_color.1) * blend;
        self.current_color.2 += (tc.2 - self.current_color.2) * blend;

        let w = self.width.max(10.0);
        let h = self.height.max(10.0);
        let mut rng = rand::thread_rng();

        match self.mode {
            ParticleMode::Idle => {
                for p in &mut self.particles {
                    p.vx = 0.0;
                    p.vy = 0.0;
                }
            }
            ParticleMode::Connecting => {
                let ease_x = 1.0 - (-6.5 * dt).exp();
                let ease_y = 1.0 - (-6.0 * dt).exp();
                for p in &mut self.particles {
                    let target_vx = dir * (270.0 + p.depth * 250.0);
                    p.vx += (target_vx - p.vx) * ease_x;
                    p.vy += (0.0 - p.vy) * ease_y;
                    p.x += p.vx * dt;
                    p.y += p.vy * dt;
                    wrap_horizontal(p, w, h, dir, &mut rng);
                }
            }
            ParticleMode::Connected { speed_factor } => {
                // Smooth exponential deceleration/acceleration of the exact same particles
                // — zero teleporting, zero sudden spawning!
                let sf = speed_factor.clamp(0.18, 1.0);
                let ease_x = 1.0 - (-3.2 * dt).exp();
                let ease_y = 1.0 - (-4.0 * dt).exp();
                for p in &mut self.particles {
                    let target_vx = dir * (48.0 + p.depth * 68.0) * sf;
                    p.vx += (target_vx - p.vx) * ease_x;
                    p.phase += dt * 1.3;
                    let gentle_vy = p.phase.sin() * 2.8 * p.depth;
                    p.vy += (gentle_vy - p.vy) * ease_y;
                    p.x += p.vx * dt;
                    p.y = (p.y + p.vy * dt).clamp(6.0, (h - 6.0).max(8.0));
                    wrap_horizontal(p, w, h, dir, &mut rng);
                }
            }
            ParticleMode::LowSpeed => {
                let ease = 1.0 - (-3.8 * dt).exp();
                for p in &mut self.particles {
                    let target_vx = dir * (9.0 + p.depth * 13.0);
                    p.vx += (target_vx - p.vx) * ease;
                    p.vy += (0.0 - p.vy) * ease;
                    p.x += p.vx * dt;
                    p.y += p.vy * dt;
                    wrap_horizontal(p, w, h, dir, &mut rng);
                }
            }
            ParticleMode::StalledReconnecting => {
                for p in &mut self.particles {
                    p.vx *= (-4.2 * dt).exp();
                    p.phase += dt * 7.2;
                    let jitter_x = (p.phase * 1.3).sin() * 7.5 * p.depth;
                    let jitter_y = (p.phase * 1.9).cos() * 5.5 * p.depth;
                    p.x = (p.x + (p.vx + jitter_x) * dt).clamp(6.0, (w - 6.0).max(8.0));
                    p.y = (p.y + jitter_y * dt).clamp(6.0, (h - 6.0).max(8.0));
                }
            }
            ParticleMode::DisconnectScatter { mut remaining_s } => {
                remaining_s -= dt;
                let drag = (-2.9 * dt).exp();
                for p in &mut self.particles {
                    p.x += p.vx * dt;
                    p.y += p.vy * dt;
                    p.vx *= drag;
                    p.vy *= drag;
                    if p.x < 6.0 {
                        p.x = 6.0;
                        p.vx = p.vx.abs() * 0.45;
                    } else if p.x > w - 6.0 {
                        p.x = w - 6.0;
                        p.vx = -p.vx.abs() * 0.45;
                    }
                    if p.y < 6.0 {
                        p.y = 6.0;
                        p.vy = p.vy.abs() * 0.45;
                    } else if p.y > h - 6.0 {
                        p.y = h - 6.0;
                        p.vy = -p.vy.abs() * 0.45;
                    }
                }
                if remaining_s <= 0.0 {
                    for p in &mut self.particles {
                        p.vx = 0.0;
                        p.vy = 0.0;
                    }
                    self.mode = ParticleMode::Idle;
                } else {
                    self.mode = ParticleMode::DisconnectScatter { remaining_s };
                }
            }
        }
    }

    fn draw(&self, cr: &cairo::Context, w: f64, h: f64) {
        let (r, g, b) = self.current_color;

        // Subtle enchanted ambient glow biased toward the open space / connect button side
        let glow_cx = if self.rtl { w * 0.16 } else { w * 0.84 };
        let glow_cy = h * 0.5;
        let grad = cairo::RadialGradient::new(glow_cx, glow_cy, 10.0, glow_cx, glow_cy, w * 0.62);
        let glow_mult = match self.mode {
            ParticleMode::Idle => 0.40,
            ParticleMode::Connecting => 1.30,
            ParticleMode::Connected { .. } => 1.00,
            ParticleMode::LowSpeed | ParticleMode::StalledReconnecting => 0.90,
            ParticleMode::DisconnectScatter { remaining_s } => 0.40 + (remaining_s / 1.25) * 0.70,
        };
        let a0 = (self.palette.hero_glow_alpha * glow_mult).clamp(0.0, 0.30);
        grad.add_color_stop_rgba(0.0, r, g, b, a0);
        grad.add_color_stop_rgba(1.0, r, g, b, 0.0);
        let _ = cr.set_source(&grad);
        cr.rectangle(0.0, 0.0, w, h);
        let _ = cr.fill();

        // Draw delicate "زیر زیر" particles with soft text-zone readability attenuation
        for p in &self.particles {
            if p.x < -40.0 || p.x > w + 40.0 {
                continue;
            }
            let speed = p.vx.hypot(p.vy);
            let light_scale = if self.palette.is_light { 0.88 } else { 1.0 };

            // Gently soften particles directly behind the main title text block so typography
            // stays razor-sharp while particles shimmer clearly across the open field!
            let in_text_zone = if self.rtl {
                p.x > w * 0.48 && p.y > h * 0.25 && p.y < h * 0.82
            } else {
                p.x < w * 0.52 && p.y > h * 0.25 && p.y < h * 0.82
            };
            let zone_mult = if in_text_zone { 0.55 } else { 1.0 };
            let alpha = (p.alpha * light_scale * zone_mult).clamp(0.07, 0.72);

            if speed > 34.0 {
                let tail_len = (speed * 0.072).clamp(4.0, 44.0);
                let ux = p.vx / speed;
                let uy = p.vy / speed;
                let x0 = p.x - ux * tail_len;
                let y0 = p.y - uy * tail_len;

                let streak = cairo::LinearGradient::new(x0, y0, p.x, p.y);
                streak.add_color_stop_rgba(0.0, r, g, b, 0.0);
                streak.add_color_stop_rgba(1.0, r, g, b, alpha * 0.68);
                let _ = cr.set_source(&streak);
                cr.set_line_width((p.radius * 1.1).max(1.0));
                cr.set_line_cap(cairo::LineCap::Round);
                cr.move_to(x0, y0);
                cr.line_to(p.x, p.y);
                let _ = cr.stroke();
            }

            if p.depth > 0.72 {
                cr.set_source_rgba(r, g, b, alpha * 0.20);
                cr.arc(p.x, p.y, p.radius * 2.35, 0.0, std::f64::consts::TAU);
                let _ = cr.fill();
            }

            cr.set_source_rgba(r, g, b, alpha);
            cr.arc(p.x, p.y, p.radius, 0.0, std::f64::consts::TAU);
            let _ = cr.fill();
        }
    }
}

fn wrap_horizontal(p: &mut Particle, w: f64, h: f64, dir: f64, rng: &mut impl Rng) {
    if dir > 0.0 && p.x > w + 14.0 {
        p.x = -10.0;
        p.y = rng.gen_range(8.0..(h - 8.0).max(12.0));
    } else if dir < 0.0 && p.x < -14.0 {
        p.x = w + 10.0;
        p.y = rng.gen_range(8.0..(h - 8.0).max(12.0));
    }
}

#[derive(Clone)]
pub struct ParticleCanvas {
    pub widget: DrawingArea,
    sim: Rc<RefCell<ParticleSim>>,
}

impl ParticleCanvas {
    pub fn new(palette: ParticlePalette) -> Self {
        let area = DrawingArea::new();
        area.set_hexpand(true);
        area.set_vexpand(true);
        area.set_can_target(false);

        let sim = Rc::new(RefCell::new(ParticleSim::new(palette)));

        {
            let sim_draw = sim.clone();
            area.set_draw_func(move |_da, cr, w, h| {
                let mut s = sim_draw.borrow_mut();
                s.ensure_particles(w as f64, h as f64);
                s.draw(cr, w as f64, h as f64);
            });
        }

        {
            let sim_tick = sim.clone();
            area.add_tick_callback(move |da, clock| {
                let now_us = clock.frame_time();
                let mut s = sim_tick.borrow_mut();
                let dt = match s.last_frame_us {
                    Some(prev) if now_us > prev => (now_us - prev) as f64 / 1_000_000.0,
                    _ => 1.0 / 60.0,
                };
                s.last_frame_us = Some(now_us);

                let tc = s.target_color();
                let color_diff = (tc.0 - s.current_color.0).abs()
                    + (tc.1 - s.current_color.1).abs()
                    + (tc.2 - s.current_color.2).abs();

                if !matches!(s.mode, ParticleMode::Idle) || color_diff > 0.005 {
                    s.step(dt);
                    da.queue_draw();
                }
                glib::ControlFlow::Continue
            });
        }

        Self { widget: area, sim }
    }

    pub fn set_mode(&self, mode: ParticleMode) {
        self.sim.borrow_mut().set_mode(mode);
        self.widget.queue_draw();
    }

    pub fn set_speed_factor(&self, speed_factor: f64) {
        let mut s = self.sim.borrow_mut();
        if let ParticleMode::Connected { .. } = s.mode {
            s.mode = ParticleMode::Connected { speed_factor };
        }
    }

    pub fn set_palette(&self, palette: ParticlePalette) {
        self.sim.borrow_mut().palette = palette;
        self.widget.queue_draw();
    }

    pub fn set_rtl(&self, rtl: bool) {
        self.sim.borrow_mut().rtl = rtl;
        self.widget.queue_draw();
    }
}
