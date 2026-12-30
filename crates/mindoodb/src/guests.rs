use crate::{Error, Object, Result};
use mindoodb_core::app::{App, GuestLinkKind, NewGuestLink};
use std::sync::Arc;

pub use mindoodb_core::app::{
    GuestAccess, GuestContent, GuestFile, GuestLink, GuestLinkInfo, GuestLinkUse as GuestLinkUsage, GuestRefused,
    NewLink as CreatedGuestLink,
};

/// How a guest gets in with a link.
#[derive(Clone, Debug)]
pub struct GuestLinkOptions<'a> {
    /// What the guest sees before the PIN, such as who sent the link.
    pub name: &'a str,
    /// At least 4 characters. Send it another way than the link.
    pub pin: &'a str,
    pub days: u32,
    /// How often a guest can open it, or how many documents can be handed in.
    pub limit: u32,
}
impl GuestLinkOptions<'_> {
    fn link(&self, about: GuestLinkKind) -> NewGuestLink {
        NewGuestLink { about, name: self.name.into(), pin: self.pin.into(), days: self.days, limit: Some(self.limit) }
    }
}

/// Links for people who are not in the tenant: to read one document, or to hand some in. Everything stays encrypted on the
/// server, for the key is in the link.
///
/// ```no_run
/// # fn f(team: &mindoodb::Tenant, report: &str) -> mindoodb::Result<()> {
/// use mindoodb::{GuestAccess, GuestLinkOptions, Guests};
/// team.guests().set_access(Some(&GuestAccess::default()))?;     // once, by an administrator
/// let options = GuestLinkOptions { name: "Anna Smith", pin: "4711", days: 14, limit: 5 };
/// let link = team.guests().create_read_link("reports", report, &options)?.link;
///
/// // The guest, who needs no tenant.
/// let content = Guests::open(&link, "4711")?;
/// println!("{}, {} files", content.fields["title"], content.files.len());
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct Guests(pub(crate) Arc<App>);
impl Guests {
    /// None: there are no links for guests. A tenant begins like that.
    pub fn access(&self) -> Result<Option<GuestAccess>> {
        Ok(self.0.guest_access()?)
    }
    /// Whether members of the tenant can make links for guests, and with which limits. None ends all links that there are.
    /// For administrators.
    pub fn set_access(&self, access: Option<&GuestAccess>) -> Result<()> {
        Ok(self.0.set_guest_access(access)?)
    }
    /// To read one document as it is now, with its files. Later changes do not get into the copy. This syncs, so the guest
    /// can use the link at once.
    pub fn create_read_link(&self, database: &str, id: &str, options: &GuestLinkOptions) -> Result<CreatedGuestLink> {
        Ok(self.0.create_guest_link(&options.link(GuestLinkKind::Read { database: database.into(), id: id.into() }))?)
    }
    /// To hand in documents with files, which get into this database. Its name starts with `gfolders_`. Besides the person
    /// at this device, `readers` can read them.
    pub fn create_upload_link(&self, database: &str, readers: &[&str], options: &GuestLinkOptions) -> Result<CreatedGuestLink> {
        let readers = readers.iter().map(|r| r.to_string()).collect();
        Ok(self.0.create_guest_link(&options.link(GuestLinkKind::Upload { database: database.into(), readers }))?)
    }
    /// Those that this person made, the latest first.
    pub fn links(&self) -> Result<Vec<GuestLink>> {
        Ok(self.0.guest_links()?)
    }
    /// Asks the server. None if it does not know the link.
    pub fn usage(&self, link: &GuestLink) -> Result<Option<GuestLinkUsage>> {
        Ok(self.0.guest_link_use(&link.id)?)
    }
    /// The link does not work any more, also for somebody who has it open. What was handed in stays. This syncs.
    pub fn revoke(&self, link: &GuestLink) -> Result<()> {
        Ok(self.0.revoke_guest_link(&link.id)?)
    }
    /// Also opens a link again that is locked after wrong ones. This syncs.
    pub fn set_pin(&self, link: &GuestLink, pin: &str) -> Result<()> {
        Ok(self.0.set_guest_link_pin(&link.id, pin)?)
    }

    // ---- for a guest

    /// What a link says before the PIN. `link` is what [`create_read_link`](Self::create_read_link) returned, or a whole
    /// address with it after the `#`.
    pub fn read(link: &str) -> Result<GuestLinkInfo> {
        Ok(App::read_guest_link(link)?)
    }
    /// The document with its files. Each time counts. If the PIN is wrong, see [`Error::guest_refused`].
    pub fn open(link: &str, pin: &str) -> Result<GuestContent> {
        Ok(App::open_guest_link(link, pin)?)
    }
    /// Hands in a document, which only the readers of the link can open, and returns its id. It has `kind` in the field
    /// `type`, and in `delivery` which link it came by.
    pub fn send(link: &str, pin: &str, kind: &str, fields: Object, files: Vec<GuestFile>) -> Result<String> {
        Ok(App::send_to_guest_link(link, pin, kind, &GuestContent { fields, files })?)
    }
}
impl Error {
    /// The PIN of a link for guests was wrong, or the link does not work any more.
    pub fn guest_refused(&self) -> Option<&GuestRefused> {
        self.0.downcast_ref()
    }
}
