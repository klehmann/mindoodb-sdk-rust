//! Documents by their place: in a circle or in a box on the map (reference: `geo.ts`).
use super::fail;
use crate::collate::Collation;
use crate::summary::extract::field_value;
use crate::summary::sql::Condition;
use crate::summary::SummaryConfig;
use anyhow::Result;
use serde::Deserialize;
use serde_json::{Map, Value};

/// Mean radius of the earth in meters.
const EARTH: f64 = 6_371_008.8;

/// In degrees, as GPS has them.
#[derive(Clone, Copy, Debug, PartialEq, Deserialize)]
pub struct Point {
    pub lat: f64,
    pub lng: f64,
}
impl Point {
    /// Meters on a sphere, at most 0.6 % off.
    pub fn distance(self, to: Point) -> f64 {
        let half = |a: f64, b: f64| ((b - a).to_radians() / 2.0).sin();
        let (lat, lng) = (half(self.lat, to.lat), half(self.lng, to.lng));
        let h = lat * lat + self.lat.to_radians().cos() * to.lat.to_radians().cos() * lng * lng;
        2.0 * EARTH * h.sqrt().min(1.0).asin()
    }
}
/// With `west` greater than `east`, or `east` beyond 180, it goes across the 180th meridian.
#[derive(Clone, Copy, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoBox {
    pub south: f64,
    pub west: f64,
    pub north: f64,
    pub east: f64,
}
/// Degrees to the east, 0 up to 360.
fn eastward(from: f64, to: f64) -> f64 {
    (to - from).rem_euclid(360.0)
}
impl GeoBox {
    const fn is_round(&self) -> bool {
        self.east - self.west >= 360.0
    }
    pub fn contains(&self, p: Point) -> bool {
        let across = self.is_round() || eastward(self.west, p.lng) <= eastward(self.west, self.east);
        (self.south..=self.north).contains(&p.lat) && across
    }
    /// The smallest one around a circle.
    fn around(center: Point, radius: f64) -> Self {
        // A little larger, so that rounding leaves no point out.
        let angle = radius / EARTH * (1.0 + 1e-9) + 1e-9;
        let (south, north) = (center.lat - angle.to_degrees(), center.lat + angle.to_degrees());
        if south <= -90.0 || north >= 90.0 {
            return Self { south: south.max(-90.0), north: north.min(90.0), west: -180.0, east: 180.0 };
        }
        let width = (angle.sin() / center.lat.to_radians().cos()).min(1.0).asin().to_degrees();
        Self { south, north, west: center.lng - width, east: center.lng + width }
    }
}

/// Which places. With both a point and a box, those in both.
#[derive(Clone, Debug, PartialEq)]
pub struct Geo {
    /// The fields with latitude and longitude.
    pub fields: (String, String),
    /// Rows get their distance to it, and the nearest come first, unless `sort_by` says otherwise.
    pub around: Option<Point>,
    /// So many meters from the point at most.
    pub radius: Option<f64>,
    pub within: Option<GeoBox>,
}
impl Geo {
    fn new() -> Self {
        Self { fields: ("lat".into(), "lng".into()), around: None, radius: None, within: None }
    }
    pub fn around(lat: f64, lng: f64) -> Self {
        Self { around: Some(Point { lat, lng }), ..Self::new() }
    }
    pub fn within(b: GeoBox) -> Self {
        Self { within: Some(b), ..Self::new() }
    }
    pub fn radius(self, meters: f64) -> Self {
        Self { radius: Some(meters), ..self }
    }
    pub fn fields(self, lat: &str, lng: &str) -> Self {
        Self { fields: (lat.into(), lng.into()), ..self }
    }
    pub(super) fn check(&self) -> Result<()> {
        if self.around.is_none() && self.within.is_none() {
            return fail("A geo clause needs a point (around) or a box (within).");
        }
        let is_lat = |l: f64| (-90.0..=90.0).contains(&l);
        if self.around.is_some_and(|p| !is_lat(p.lat) || !p.lng.is_finite()) {
            return fail("The point of a geo clause needs lat (-90 to 90) and lng in degrees.");
        }
        if self.radius.is_some_and(|r| r.is_nan() || r < 0.0) {
            return fail("The radius of a geo clause is a number of meters, 0 or more.");
        }
        let is_box = |b: GeoBox| is_lat(b.south) && is_lat(b.north) && b.south <= b.north && b.west.is_finite() && b.east.is_finite();
        if self.within.is_some_and(|b| !is_box(b)) {
            return fail("The box of a geo clause needs south, west, north and east in degrees, with south not above north.");
        }
        Ok(())
    }
    /// None if the document is not at such a place, otherwise its distance to the point,
    /// or 0 without one.
    pub(super) fn test(&self, doc: &Map<String, Value>) -> Option<f64> {
        let number = |f: &str| field_value(doc, f)?.as_f64();
        let p = Point { lat: number(&self.fields.0)?, lng: number(&self.fields.1)? };
        let is_place = (-90.0..=90.0).contains(&p.lat) && (-180.0..=180.0).contains(&p.lng);
        if !is_place || self.within.is_some_and(|b| !b.contains(p)) {
            return None;
        }
        let distance = self.around.map_or(0.0, |c| c.distance(p));
        (distance <= self.radius.unwrap_or(f64::INFINITY)).then_some(distance)
    }
    /// What an index knows about it. Lets more through than `test`.
    pub(super) fn condition(&self, c: &SummaryConfig, collation: Collation) -> Condition {
        let circle = self.around.zip(self.radius).map(|(p, r)| GeoBox::around(p, r));
        let mut parts = vec![Condition::unknown()];
        for b in self.within.into_iter().chain(circle) {
            parts.extend(Condition::between(&self.fields.0, b.south, b.north, c, collation));
            // One across the 180th meridian has two ranges: left to `test`.
            let west = eastward(-180.0, b.west) - 180.0;
            let east = west + if b.is_round() { 360.0 } else { eastward(b.west, b.east) };
            if east <= 180.0 {
                parts.extend(Condition::between(&self.fields.1, west, east, c, collation));
            }
        }
        Condition::all(parts)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFields {
    lat: String,
    lng: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAround {
    lat: f64,
    lng: f64,
    radius: Option<f64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawGeo {
    fields: Option<RawFields>,
    around: Option<RawAround>,
    within: Option<GeoBox>,
}
impl From<RawGeo> for Geo {
    fn from(r: RawGeo) -> Self {
        let mut geo = Self { within: r.within, ..Self::new() };
        if let Some(f) = r.fields {
            geo.fields = (f.lat, f.lng);
        }
        if let Some(a) = r.around {
            geo.around = Some(Point { lat: a.lat, lng: a.lng });
            geo.radius = a.radius;
        }
        geo
    }
}
