//! # Request Grouping Mechanism
//!
//! This module provides the [`Group`] structure, which defines the logical boundaries
//! for categorizing and segregating outbound requests.
//!
//! ## Concept
//! A `Group` acts as a multi-dimensional identity for a request. In complex networking
//! stack environments, two requests targeting the same destination may belong to
//! distinct logical groups due to different metadata, security contexts, or
//! routing requirements.
//!
//! ## Logical Segregation
//! By assigning requests to different groups, the system ensures:
//! 1. **Contextual Isolation**: Requests are processed and dispatched within their defined logical
//!    partitions.
//! 2. **Deterministic Identity**: The criteria are kept sorted, so the identity of a group is
//!    stable and invariant to the order in which grouping criteria are applied.
//! 3. **Resource Affinity**: Resource management (such as connection pooling) respects these
//!    boundaries, ensuring that resources are never leaked across different request groups.

// VIPER-PATCH(group-compact): the criteria are shared, not a map per clone.
use std::sync::Arc;

use http::{Uri, Version};
use name::GroupId;

// VIPER-PATCH(request-connect-fields): a tunnel's `CONNECT` fields.
use crate::{
    client::layer::config::ConnectFields, conn::net::SocketBindOptions, proxy::Matcher,
};

macro_rules! impl_group_variants {
    ($($name:ident $(($ty:ty))?,)*) => {
        #[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, PartialOrd, Ord)]
        enum GroupKey {
            $($name,)*
        }

        #[derive(Debug, Clone, Hash, PartialEq, Eq)]
        enum GroupVariant {
            $($name $(($ty))?,)*
        }
    }
}

impl_group_variants! {
    Request(Group),
    Emulate(Group),
    Named(GroupId),
    Uri(Uri),
    Version(Version),
    Proxy(Matcher),
    SocketBind(Option<SocketBindOptions>),
    // VIPER-PATCH(request-connect-fields): a tunnel's `CONNECT` fields.
    // VIPER-PATCH(group-compact): boxed, since it is rare and twice the size
    // of any other criterion.
    ConnectFields(Box<ConnectFields>),
}

/// A logical identifier for request grouping.
///
/// `Group` encapsulates the criteria that define a request's execution context.
/// Requests with non-identical `Group` states are treated as belonging to
/// different logical partitions, preventing unintended interaction or
/// resource sharing between them.
// VIPER-PATCH(group-compact): one entry per key, sorted by key, in a shared
// slice of exactly that many. A pool, a TLS session store and a caller's
// records keep a group per connection key, and a `BTreeMap` allocates room
// for 11 entries for each clone of a group of one. A clone shares the
// entries, and `extend` never changes a shared slice. Equality and the hash
// are the map's: the length, then each key and value in key order.
#[derive(Debug, Default, Clone, Hash, PartialEq, Eq)]
pub struct Group(Arc<[(GroupKey, GroupVariant)]>);

impl Group {
    /// Creates a new [`Group`] with a custom string or numeric identifier.
    #[inline]
    pub fn new<N: Into<GroupId>>(name: N) -> Self {
        // VIPER-PATCH(group-compact): room for this entry alone.
        Group(Arc::new([(
            GroupKey::Named,
            GroupVariant::Named(name.into()),
        )]))
    }

    /// Groups the request by a specific target [`Uri`].
    #[inline]
    pub(crate) fn uri(&mut self, uri: Uri) -> &mut Self {
        self.extend(GroupKey::Uri, GroupVariant::Uri(uri))
    }

    /// Groups the request by its required HTTP [`Version`].
    #[inline]
    pub(crate) fn version(&mut self, version: Option<Version>) -> &mut Self {
        self.extend(GroupKey::Version, version.map(GroupVariant::Version))
    }

    /// Groups the request based on its proxy [`Matcher`] criteria.
    #[inline]
    pub(crate) fn proxy(&mut self, proxy: Option<Matcher>) -> &mut Self {
        self.extend(GroupKey::Proxy, proxy.map(GroupVariant::Proxy))
    }

    /// Groups the request by its resolved socket bind options.
    #[inline]
    pub(crate) fn socket_bind(&mut self, opts: Option<SocketBindOptions>) -> &mut Self {
        self.extend(GroupKey::SocketBind, GroupVariant::SocketBind(opts))
    }

    // VIPER-PATCH(request-connect-fields): a tunnel opened with a request's
    // own `CONNECT` fields serves only requests with the same fields.
    /// Groups the request by the fields of its tunnel's `CONNECT`.
    #[inline]
    pub(crate) fn connect_fields(&mut self, fields: Option<ConnectFields>) -> &mut Self {
        // VIPER-PATCH(group-compact): boxed.
        let fields = fields.map(|fields| GroupVariant::ConnectFields(Box::new(fields)));
        self.extend(GroupKey::ConnectFields, fields)
    }

    /// Creates a nested request group.
    #[inline]
    pub(crate) fn request(&mut self, group: Group) -> &mut Self {
        self.extend(GroupKey::Request, GroupVariant::Request(group))
    }

    /// Groups the request by its emulation-layer characteristics.
    #[inline]
    pub(crate) fn emulate(&mut self, group: Group) -> &mut Self {
        self.extend(GroupKey::Emulate, GroupVariant::Emulate(group))
    }

    #[inline]
    fn extend<T: Into<Option<GroupVariant>>>(&mut self, id: GroupKey, entry: T) -> &mut Self {
        if let Some(entry) = entry.into() {
            // VIPER-PATCH(group-compact): in the key's place, replacing its
            // entry if it has one; a slice of the new length is made for a
            // new key, and a shared slice is copied before it changes.
            match self.0.binary_search_by_key(&id, |(key, _)| *key) {
                Ok(at) => Arc::make_mut(&mut self.0)[at].1 = entry,
                Err(at) => {
                    let (before, after) = self.0.split_at(at);
                    self.0 = before
                        .iter()
                        .cloned()
                        .chain(std::iter::once((id, entry)))
                        .chain(after.iter().cloned())
                        .collect();
                }
            }
        }
        self
    }
}

impl From<u64> for Group {
    #[inline]
    fn from(value: u64) -> Self {
        Group::new(value)
    }
}

impl From<&'static str> for Group {
    #[inline]
    fn from(value: &'static str) -> Self {
        Group::new(value)
    }
}

impl From<String> for Group {
    #[inline]
    fn from(value: String) -> Self {
        Group::new(value)
    }
}

impl From<Box<str>> for Group {
    #[inline]
    fn from(value: Box<str>) -> Self {
        Group::new(value)
    }
}

mod name {

    /// A group identifier that can be a string or a numeric tag.
    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    pub enum GroupId {
        Borrowed(&'static str),
        Owned(Box<str>),
        Number(u64),
    }

    impl From<&'static str> for GroupId {
        #[inline]
        fn from(value: &'static str) -> Self {
            Self::Borrowed(value)
        }
    }

    impl From<String> for GroupId {
        #[inline]
        fn from(value: String) -> Self {
            Self::Owned(value.into_boxed_str())
        }
    }

    impl From<Box<str>> for GroupId {
        #[inline]
        fn from(value: Box<str>) -> Self {
            Self::Owned(value)
        }
    }

    impl From<u64> for GroupId {
        #[inline]
        fn from(value: u64) -> Self {
            Self::Number(value)
        }
    }
}

#[cfg(test)]
mod tests {
    // VIPER-PATCH(group-compact): the map a group is compared with.
    use std::collections::BTreeMap;
    use std::hash::{DefaultHasher, Hash, Hasher};

    use super::*;
    use crate::Proxy;

    #[test]
    fn test_group_identity_invariance() {
        let mut g1 = Group::default();
        g1.extend(GroupKey::Named, GroupVariant::Named("worker".into()));
        g1.extend(GroupKey::Version, GroupVariant::Version(Version::HTTP_2));

        let mut g2 = Group::default();
        g2.extend(GroupKey::Version, GroupVariant::Version(Version::HTTP_2));
        g2.extend(GroupKey::Named, GroupVariant::Named("worker".into()));

        let mut h1 = DefaultHasher::new();
        g1.hash(&mut h1);

        let mut h2 = DefaultHasher::new();
        g2.hash(&mut h2);

        assert_eq!(
            h1.finish(),
            h2.finish(),
            "Request groups must maintain identical hashes regardless of criteria insertion order"
        );
    }

    // VIPER-PATCH(group-compact): the tests below.
    fn hash_of<T: Hash>(value: &T) -> u64 {
        let mut hasher = DefaultHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    #[test]
    fn a_clone_shares_its_entries_until_one_of_the_two_changes() {
        let named = Group::new("partition".to_owned());
        let mut keyed = named.clone();
        assert!(Arc::ptr_eq(&named.0, &keyed.0), "a clone copies nothing");

        keyed.uri(Uri::from_static("https://a.example/"));
        assert!(!Arc::ptr_eq(&named.0, &keyed.0));
        assert_eq!(named, Group::new("partition".to_owned()));
        assert_ne!(named, keyed);

        let mut request = Group::default();
        request.request(named.clone());
        let kept = request.0.iter().find_map(|(_, entry)| match entry {
            GroupVariant::Request(group) => Some(group),
            _ => None,
        });
        assert!(kept.is_some_and(|group| Arc::ptr_eq(&group.0, &named.0)));
    }

    #[test]
    fn a_criterion_given_again_replaces_the_first() {
        let mut group = Group::default();
        group.version(Some(Version::HTTP_11));
        group.uri(Uri::from_static("https://a.example/"));
        group.version(Some(Version::HTTP_2)).version(None);

        let mut other = Group::default();
        other.uri(Uri::from_static("https://a.example/"));
        other.version(Some(Version::HTTP_2));

        assert_eq!(group.0.len(), 2);
        assert_eq!(group, other);
        assert_eq!(hash_of(&group), hash_of(&other));
    }

    /// A group with every kind of entry, its criteria given in the order
    /// `order` names them, and the same entries in a map.
    fn full(order: [usize; 8]) -> (Group, BTreeMap<GroupKey, GroupVariant>) {
        let proxy = || {
            Proxy::all("http://proxy.example:3128")
                .unwrap()
                .into_matcher()
        };
        let fields = ConnectFields::default;
        let uri = || Uri::from_static("https://a.example/");
        let mut group = Group::default();
        for step in order {
            let len = group.0.len();
            match step {
                0 => group.request(Group::new("partition")),
                1 => group.emulate(Group::new(7)),
                2 => group.extend(GroupKey::Named, GroupVariant::Named("worker".into())),
                3 => group.uri(uri()),
                4 => group.version(Some(Version::HTTP_2)),
                5 => group.proxy(Some(proxy())),
                6 => group.socket_bind(None),
                _ => group.connect_fields(Some(fields())),
            };
            assert_eq!(group.0.len(), len + 1, "one entry for step {step}");
        }
        let map = BTreeMap::from([
            (
                GroupKey::ConnectFields,
                GroupVariant::ConnectFields(Box::new(fields())),
            ),
            (GroupKey::SocketBind, GroupVariant::SocketBind(None)),
            (GroupKey::Proxy, GroupVariant::Proxy(proxy())),
            (GroupKey::Version, GroupVariant::Version(Version::HTTP_2)),
            (GroupKey::Uri, GroupVariant::Uri(uri())),
            (GroupKey::Named, GroupVariant::Named("worker".into())),
            (GroupKey::Emulate, GroupVariant::Emulate(Group::new(7))),
            (
                GroupKey::Request,
                GroupVariant::Request(Group::new("partition")),
            ),
        ]);
        (group, map)
    }

    #[test]
    fn a_group_is_the_sorted_map_of_its_entries_in_any_order() {
        let (first, map) = full([0, 1, 2, 3, 4, 5, 6, 7]);
        for order in [[7, 6, 5, 4, 3, 2, 1, 0], [3, 7, 0, 5, 1, 6, 2, 4]] {
            let (group, _) = full(order);
            assert_eq!(group, first, "{order:?}");
            assert_eq!(hash_of(&group), hash_of(&first), "{order:?}");
        }
        assert!(first.0.iter().map(|(key, value)| (key, value)).eq(&map));
        assert_eq!(hash_of(&first), hash_of(&map));
        assert_eq!(
            hash_of(&Group::default()),
            hash_of(&BTreeMap::<u8, u8>::new())
        );
    }

    #[test]
    fn a_kept_group_takes_room_for_its_entries_alone() {
        let entry = std::mem::size_of::<(GroupKey, GroupVariant)>();
        assert!(entry <= 104, "an entry takes {entry} bytes");

        // The slice's length is its room.
        assert_eq!(Group::default().0.len(), 0);
        let made = [
            Group::new("partition"),
            Group::from("partition"),
            Group::from("partition".to_owned()),
            Group::from(Box::<str>::from("partition")),
            Group::from(7),
        ];
        assert!(made.iter().all(|group| group.0.len() == 1));
        let mut group = Group::default();
        group.request(made[0].clone());
        group.uri(Uri::from_static("https://a.example/"));
        group.socket_bind(None);
        assert_eq!(std::mem::size_of_val(&*group.0), 3 * entry);
        assert_eq!(group.clone().0.len(), 3);
    }
}
