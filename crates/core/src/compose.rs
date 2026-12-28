use std::error::Error;
use std::fmt::{self, Write as _};

use crate::ids::{
    ContainerId, HostId, IdDomain, MAX_USERNS_EXTENTS, PauseId, PodmanMapExtent, RangeError,
    UserNsExtent,
};
use crate::proc_map::UserNsMap;
use crate::subid::AllowedRanges;

/// Error returned when composing a `MOUNT_ATTR_IDMAP` user namespace map or choosing
/// worker credentials in the pause user namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComposeError {
    /// A source pause ID required by `req_maps` is not mapped in the peer's userns map.
    UnmappedSourcePauseId { id: u32 },
    /// A target pause ID required by `req_maps` is not mapped in the peer's userns map.
    UnmappedTargetPauseId { id: u32 },
    /// Host ID `0` appeared in an emitted `inside` or `outside` extent (unconditionally forbidden).
    HostZeroForbidden,
    /// An emitted `inside` host ID range is not covered by the peer's allowed ranges.
    UnauthorizedInsideRange { start: u32, len: u32 },
    /// An emitted `outside` host ID range is not covered by the peer's allowed ranges.
    UnauthorizedOutsideRange { start: u32, len: u32 },
    /// `req_maps` overlapped on container IDs, or emitted extents on `inside` host IDs.
    OverlappingInside {
        first_start: u32,
        first_len: u32,
        second_start: u32,
        second_len: u32,
    },
    /// `req_maps` overlapped on pause IDs, or emitted extents on `outside` host IDs.
    OverlappingOutside {
        first_start: u32,
        first_len: u32,
        second_start: u32,
        second_len: u32,
    },
    /// `req_maps` or the coalesced mapping exceeded Linux's hard limit of `MAX_USERNS_EXTENTS`
    /// (340) extents.
    TooManyExtents { count: usize, max: usize },
    /// Range invariant error while constructing an extent.
    InvalidRange(RangeError),
}

impl fmt::Display for ComposeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnmappedSourcePauseId { id } => {
                write!(f, "source pause ID {id} is not mapped in peer userns")
            }
            Self::UnmappedTargetPauseId { id } => {
                write!(f, "target pause ID {id} is not mapped in peer userns")
            }
            Self::HostZeroForbidden => {
                write!(f, "host ID 0 is unconditionally forbidden in idmap extents")
            }
            Self::UnauthorizedInsideRange { start, len } => write!(
                f,
                "on-disk host ID range [{start}, {start}+{len}) is not authorized for peer"
            ),
            Self::UnauthorizedOutsideRange { start, len } => write!(
                f,
                "target VFS host ID range [{start}, {start}+{len}) is not authorized for peer"
            ),
            Self::OverlappingInside {
                first_start,
                first_len,
                second_start,
                second_len,
            } => write!(
                f,
                "overlapping ID map inside intervals [{first_start}, {first_start}+{first_len}) and [{second_start}, {second_start}+{second_len})"
            ),
            Self::OverlappingOutside {
                first_start,
                first_len,
                second_start,
                second_len,
            } => write!(
                f,
                "overlapping ID map outside intervals [{first_start}, {first_start}+{first_len}) and [{second_start}, {second_start}+{second_len})"
            ),
            Self::TooManyExtents { count, max } => {
                write!(f, "ID map has {count} extents (max {max})")
            }
            Self::InvalidRange(err) => write!(f, "{err}"),
        }
    }
}

impl Error for ComposeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidRange(err) => Some(err),
            _ => None,
        }
    }
}

impl From<RangeError> for ComposeError {
    fn from(err: RangeError) -> Self {
        Self::InvalidRange(err)
    }
}

/// Validated, sorted, maximally coalesced, bijective host-to-host ID map ready to write
/// to `/proc/<helper_pid>/{uid,gid}_map` for `MOUNT_ATTR_IDMAP`.
///
/// Every extent maps on-disk host ID (`inside = f_P(I)`) to container VFS host ID
/// (`outside = f_P(g(I))`), strictly excluding host ID `0` and constrained to `<= 340`
/// extents within the peer's authorized host ranges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComposedIdMap<H: HostId> {
    extents: Vec<UserNsExtent<H, H>>,
}

impl<H: HostId> ComposedIdMap<H> {
    /// Returns the sorted, coalesced extents.
    #[must_use]
    pub fn extents(&self) -> &[UserNsExtent<H, H>] {
        &self.extents
    }

    /// Translates an on-disk host ID (`inside`) to a VFS host ID (`outside`), if mapped.
    #[must_use]
    pub fn translate_inside(&self, id: H) -> Option<H> {
        let idx = self.extents.partition_point(|e| e.inside() <= id);
        if idx == 0 {
            return None;
        }
        self.extents[idx - 1].translate(id)
    }

    /// Reverse-translates a VFS host ID (`outside`) to an on-disk host ID (`inside`), if mapped.
    #[must_use]
    pub fn reverse_translate_outside(&self, id: H) -> Option<H> {
        self.extents.iter().find_map(|e| e.reverse_translate(id))
    }

    /// Formats the extents as Linux `/proc/<pid>/{uid,gid}_map` text (`"<inside> <outside> <len>\n"`).
    #[must_use]
    pub fn format_proc_map(&self) -> String {
        let mut out = String::new();
        for ext in &self.extents {
            let _ = writeln!(
                out,
                "{} {} {}",
                ext.inside().raw(),
                ext.outside().raw(),
                ext.len()
            );
        }
        out
    }
}

/// Rejects more than `MAX_USERNS_EXTENTS` requested extents, or extents that overlap on container
/// or pause IDs.
fn validate_req_maps<C, P>(req_maps: &[PodmanMapExtent<C, P>]) -> Result<(), ComposeError>
where
    C: ContainerId,
    P: PauseId<Axis = C::Axis>,
{
    // Check the count first so an oversized slice is never copied or sorted.
    if req_maps.len() > MAX_USERNS_EXTENTS {
        return Err(ComposeError::TooManyExtents {
            count: req_maps.len(),
            max: MAX_USERNS_EXTENTS,
        });
    }
    let mut extents = req_maps
        .iter()
        .map(|req| UserNsExtent::new(req.ctr_start(), req.pause_start(), req.len()))
        .collect::<Result<Vec<_>, _>>()?;
    sort_and_verify_disjoint(&mut extents)
}

/// Sorts `extents` by `inside` and verifies that both the `inside` and the `outside` intervals are
/// pairwise disjoint.
fn sort_and_verify_disjoint<I, O>(extents: &mut [UserNsExtent<I, O>]) -> Result<(), ComposeError>
where
    I: IdDomain,
    O: IdDomain<Axis = I::Axis>,
{
    extents.sort_unstable_by_key(|e| (e.inside().raw(), e.len()));
    for pair in extents.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        if a.inside_end_exclusive() > u64::from(b.inside().raw()) {
            return Err(ComposeError::OverlappingInside {
                first_start: a.inside().raw(),
                first_len: a.len(),
                second_start: b.inside().raw(),
                second_len: b.len(),
            });
        }
    }

    let mut by_outside = extents.to_vec();
    by_outside.sort_unstable_by_key(|e| (e.outside().raw(), e.len()));
    for pair in by_outside.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        if a.outside_end_exclusive() > u64::from(b.outside().raw()) {
            return Err(ComposeError::OverlappingOutside {
                first_start: a.outside().raw(),
                first_len: a.len(),
                second_start: b.outside().raw(),
                second_len: b.len(),
            });
        }
    }
    Ok(())
}

/// Composes the peer's pause userns map `f_P: P -> H` with Podman's requested container-to-pause
/// map `g: C -> P'` into a `MOUNT_ATTR_IDMAP` host-to-host userns map (`inside = f_P(I)` ->
/// `outside = f_P(g(I))`).
///
/// - When `req_maps` is empty (single-axis omitted map), composes identity over `peer_map`
///   (`inside = f_P(P)` -> `outside = f_P(P)`).
/// - Rejects `req_maps` with more than `MAX_USERNS_EXTENTS` (340) extents, even if they would
///   coalesce, or with overlapping container or pause intervals, before composing anything.
/// - Unconditionally forbids host ID `0` in both `inside` and `outside` of every extent,
///   even if `allowed` includes `0`.
/// - Verifies every emitted `inside` and `outside` range is covered by `allowed`.
/// - Verifies bijection (disjoint `inside` and disjoint `outside` intervals).
/// - Sorts extents by `inside` and coalesces adjacent contiguous segments before enforcing
///   the Linux kernel's `MAX_USERNS_EXTENTS` (340) cap.
pub fn compose_idmap<H, P, C>(
    peer_map: &UserNsMap<P, H>,
    req_maps: &[PodmanMapExtent<C, P>],
    allowed: &AllowedRanges<H>,
) -> Result<ComposedIdMap<H>, ComposeError>
where
    H: HostId,
    P: PauseId<Axis = H::Axis>,
    C: ContainerId<Axis = H::Axis>,
{
    let mut raw_extents: Vec<UserNsExtent<H, H>> = Vec::new();

    if req_maps.is_empty() {
        raw_extents.reserve(peer_map.extents().len());
        for ext in peer_map.extents() {
            raw_extents.push(UserNsExtent::new(ext.outside(), ext.outside(), ext.len())?);
        }
    } else {
        validate_req_maps(req_maps)?;
        for req in req_maps {
            let mut rem = req.len();
            // On disk, image ID `I` was extracted in U1 with pause ID `I`.
            let mut src_p = P::from_raw(req.ctr_start().raw());
            let mut dst_p = req.pause_start();

            while rem > 0 {
                let src_ext = peer_map
                    .find_extent_containing(src_p)
                    .ok_or(ComposeError::UnmappedSourcePauseId { id: src_p.raw() })?;
                let dst_ext = peer_map
                    .find_extent_containing(dst_p)
                    .ok_or(ComposeError::UnmappedTargetPauseId { id: dst_p.raw() })?;

                let src_off = src_p.raw() - src_ext.inside().raw();
                let src_avail = src_ext.len() - src_off;

                let dst_off = dst_p.raw() - dst_ext.inside().raw();
                let dst_avail = dst_ext.len() - dst_off;

                let step = rem.min(src_avail).min(dst_avail);
                let inside_h = H::from_raw(src_ext.outside().raw() + src_off);
                let outside_h = H::from_raw(dst_ext.outside().raw() + dst_off);

                raw_extents.push(UserNsExtent::new(inside_h, outside_h, step)?);

                rem -= step;
                if rem > 0 {
                    src_p = P::from_raw(src_p.raw() + step);
                    dst_p = P::from_raw(dst_p.raw() + step);
                }
            }
        }
    }

    // Security policy: unconditionally forbid host ID 0 and enforce allowed host ranges
    // on both `inside` (on-disk) and `outside` (VFS) intervals.
    for ext in &raw_extents {
        if ext.inside_range().contains_zero() || ext.outside_range().contains_zero() {
            return Err(ComposeError::HostZeroForbidden);
        }
        if !allowed.contains_id_range(ext.inside_range()) {
            return Err(ComposeError::UnauthorizedInsideRange {
                start: ext.inside().raw(),
                len: ext.len(),
            });
        }
        if !allowed.contains_id_range(ext.outside_range()) {
            return Err(ComposeError::UnauthorizedOutsideRange {
                start: ext.outside().raw(),
                len: ext.len(),
            });
        }
    }

    // Cannot fail while `peer_map` and `req_maps` are both bijective; kept as defense in depth. The
    // coalescing below relies on the resulting `inside` order.
    sort_and_verify_disjoint(&mut raw_extents)?;

    // Coalesce adjacent contiguous segments before enforcing the 340-extent cap.
    let mut coalesced: Vec<UserNsExtent<H, H>> = Vec::with_capacity(raw_extents.len());
    for next in raw_extents {
        if let Some(prev) = coalesced.last_mut()
            && prev.inside_end_exclusive() == u64::from(next.inside().raw())
            && prev.outside_end_exclusive() == u64::from(next.outside().raw())
        {
            let combined_len =
                prev.len()
                    .checked_add(next.len())
                    .ok_or(ComposeError::InvalidRange(RangeError::OutOfBounds {
                        start: prev.inside().raw(),
                        len: u32::MAX,
                    }))?;
            *prev = UserNsExtent::new(prev.inside(), prev.outside(), combined_len)?;
            continue;
        }
        coalesced.push(next);
    }

    if coalesced.len() > MAX_USERNS_EXTENTS {
        return Err(ComposeError::TooManyExtents {
            count: coalesced.len(),
            max: MAX_USERNS_EXTENTS,
        });
    }

    Ok(ComposedIdMap { extents: coalesced })
}

/// Chooses the pause-userns UID or GID that the daemon worker should switch to inside `U1`
/// before calling `fsopen("overlay")` + `FSCONFIG_CMD_CREATE`.
///
/// - If `req_maps` is non-empty: prefers `g(0)` (container root's pause ID), falling back to
///   `req_maps[0].pause_start()`. Verifies the chosen pause ID is mapped in `peer_map`.
/// - If `req_maps` is empty (identity axis): prefers pause ID `0` if mapped in `peer_map`,
///   falling back to `peer_map.first_inside()`.
pub fn choose_worker_pause_id<H, P, C>(
    peer_map: &UserNsMap<P, H>,
    req_maps: &[PodmanMapExtent<C, P>],
) -> Result<P, ComposeError>
where
    H: HostId,
    P: PauseId<Axis = H::Axis>,
    C: ContainerId<Axis = H::Axis>,
{
    if req_maps.is_empty() {
        let zero = P::from_raw(0);
        if peer_map.contains_inside(zero) {
            return Ok(zero);
        }
        return Ok(peer_map.first_inside());
    }

    let chosen = req_maps
        .iter()
        .find_map(|ext| ext.translate(C::from_raw(0)))
        .unwrap_or_else(|| req_maps[0].pause_start());

    if !peer_map.contains_inside(chosen) {
        return Err(ComposeError::UnmappedTargetPauseId { id: chosen.raw() });
    }
    Ok(chosen)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};

    use super::*;
    use crate::ids::{ContainerGid, ContainerUid, HostGid, HostUid, IdRange, PauseGid, PauseUid};
    use crate::proc_map::parse_proc_idmap;
    use crate::subid::parse_subid_ranges;

    fn ext_peer_uid_map() -> UserNsMap<PauseUid, HostUid> {
        parse_proc_idmap::<PauseUid, HostUid>(
            "         0       1001          1\n         1     165536      65536\n",
        )
        .unwrap()
    }

    fn ext_allowed_uids() -> AllowedRanges<HostUid> {
        parse_subid_ranges(
            HostUid(1001),
            Some("ext"),
            HostUid(1001),
            "ext:165536:65536\n",
        )
        .unwrap()
    }

    #[test]
    fn compose_keep_id_exact_extents_and_formatting() {
        let peer_map = ext_peer_uid_map();
        let allowed = ext_allowed_uids();
        let req_maps = [
            PodmanMapExtent::new(ContainerUid(0), PauseUid(1), 1001).unwrap(),
            PodmanMapExtent::new(ContainerUid(1001), PauseUid(0), 1).unwrap(),
            PodmanMapExtent::new(ContainerUid(1002), PauseUid(1002), 64535).unwrap(),
        ];

        let composed = compose_idmap(&peer_map, &req_maps, &allowed).unwrap();
        assert_eq!(
            composed.extents(),
            &[
                UserNsExtent::new(HostUid(1001), HostUid(165536), 1).unwrap(),
                UserNsExtent::new(HostUid(165536), HostUid(165537), 1000).unwrap(),
                UserNsExtent::new(HostUid(166536), HostUid(1001), 1).unwrap(),
                UserNsExtent::new(HostUid(166537), HostUid(166537), 64535).unwrap(),
            ]
        );
        assert_eq!(
            composed.format_proc_map(),
            "1001 165536 1\n165536 165537 1000\n166536 1001 1\n166537 166537 64535\n"
        );

        // Spot-check key UIDs and reverse-mapping
        assert_eq!(
            composed.translate_inside(HostUid(1001)),
            Some(HostUid(165536))
        ); // image root -> container root
        assert_eq!(
            composed.translate_inside(HostUid(166535)),
            Some(HostUid(166536))
        ); // image 1000 -> container 1000
        assert_eq!(
            composed.translate_inside(HostUid(166536)),
            Some(HostUid(1001))
        ); // image 1001 -> keep-id user 1001
        assert_eq!(
            composed.reverse_translate_outside(HostUid(1001)),
            Some(HostUid(166536))
        ); // keep-id write -> on-disk pause 1001
        assert_eq!(composed.translate_inside(HostUid(0)), None);

        assert_eq!(
            choose_worker_pause_id(&peer_map, &req_maps).unwrap(),
            PauseUid(1)
        );
    }

    #[test]
    fn compose_keep_id_uid_1000_exact_extents() {
        let peer_map = ext_peer_uid_map();
        let allowed = ext_allowed_uids();
        let req_maps = [
            PodmanMapExtent::new(ContainerUid(0), PauseUid(1), 1000).unwrap(),
            PodmanMapExtent::new(ContainerUid(1000), PauseUid(0), 1).unwrap(),
            PodmanMapExtent::new(ContainerUid(1001), PauseUid(1001), 64536).unwrap(),
        ];

        let composed = compose_idmap(&peer_map, &req_maps, &allowed).unwrap();
        assert_eq!(
            composed.extents(),
            &[
                UserNsExtent::new(HostUid(1001), HostUid(165536), 1).unwrap(),
                UserNsExtent::new(HostUid(165536), HostUid(165537), 999).unwrap(),
                UserNsExtent::new(HostUid(166535), HostUid(1001), 1).unwrap(),
                UserNsExtent::new(HostUid(166536), HostUid(166536), 64536).unwrap(),
            ]
        );
        assert_eq!(
            choose_worker_pause_id(&peer_map, &req_maps).unwrap(),
            PauseUid(1)
        );
    }

    #[test]
    fn compose_userns_auto_excludes_pause_zero_and_selects_container_root_pause_id() {
        let peer_map = ext_peer_uid_map();
        let allowed = ext_allowed_uids();
        // --userns=auto style: 0:1000:5000 (pause 0 is excluded from outside codomain)
        let req_maps = [PodmanMapExtent::new(ContainerUid(0), PauseUid(1000), 5000).unwrap()];

        let composed = compose_idmap(&peer_map, &req_maps, &allowed).unwrap();
        assert_eq!(
            composed.extents(),
            &[
                UserNsExtent::new(HostUid(1001), HostUid(166535), 1).unwrap(),
                UserNsExtent::new(HostUid(165536), HostUid(166536), 4999).unwrap(),
            ]
        );
        // Host 1001 (pause 0) is NOT in the outside codomain
        assert_eq!(composed.reverse_translate_outside(HostUid(1001)), None);
        // Worker uses container root's pause ID = g(0) = 1000
        assert_eq!(
            choose_worker_pause_id(&peer_map, &req_maps).unwrap(),
            PauseUid(1000)
        );
    }

    #[test]
    fn single_axis_identity_and_unmapped_pause_zero() {
        // Case 1: pause 0 IS mapped in peer_map
        let peer_map = ext_peer_uid_map();
        let allowed = ext_allowed_uids();
        let composed =
            compose_idmap::<HostUid, PauseUid, ContainerUid>(&peer_map, &[], &allowed).unwrap();
        assert_eq!(
            composed.extents(),
            &[
                UserNsExtent::new(HostUid(1001), HostUid(1001), 1).unwrap(),
                UserNsExtent::new(HostUid(165536), HostUid(165536), 65536).unwrap(),
            ]
        );
        assert_eq!(
            choose_worker_pause_id::<HostUid, PauseUid, ContainerUid>(&peer_map, &[]).unwrap(),
            PauseUid(0)
        );

        // Case 2: pause 0 is NOT mapped in peer_map (e.g. peer_map starts at pause GID 10)
        let peer_gid_map =
            parse_proc_idmap::<PauseGid, HostGid>("10 165536 100\n200 165636 50\n").unwrap();
        let allowed_gids = parse_subid_ranges(
            HostUid(1001),
            Some("ext"),
            HostGid(1001),
            "ext:165536:65536\n",
        )
        .unwrap();
        let composed_gid =
            compose_idmap::<HostGid, PauseGid, ContainerGid>(&peer_gid_map, &[], &allowed_gids)
                .unwrap();
        // Adjacent identity ranges [165536, 165636) and [165636, 165686) coalesce into one!
        assert_eq!(
            composed_gid.extents(),
            &[UserNsExtent::new(HostGid(165536), HostGid(165536), 150).unwrap()]
        );
        // choose_worker_pause_id falls back to peer_map.first_inside() = PauseGid(10)
        assert_eq!(
            choose_worker_pause_id::<HostGid, PauseGid, ContainerGid>(&peer_gid_map, &[]).unwrap(),
            PauseGid(10)
        );

        // Case 3: non-empty req_maps that does not map container ID 0 -> picks req_maps[0].pause_start
        let req_no_zero = [
            PodmanMapExtent::new(ContainerGid(10), PauseGid(200), 10).unwrap(),
            PodmanMapExtent::new(ContainerGid(20), PauseGid(10), 10).unwrap(),
        ];
        assert_eq!(
            choose_worker_pause_id(&peer_gid_map, &req_no_zero).unwrap(),
            PauseGid(200)
        );
    }

    #[test]
    fn host_zero_unconditionally_rejected_on_mapped_and_identity_axes() {
        // Scenario 1: cred.gid == 0 (primary_id == 0) + identity axis
        let peer_with_host_zero =
            parse_proc_idmap::<PauseGid, HostGid>("0 0 1\n1 165536 100\n").unwrap();
        let allowed_with_primary_zero =
            parse_subid_ranges(HostUid(1001), Some("ext"), HostGid(0), "ext:165536:100\n").unwrap();
        // Host ID 0 is stripped centrally by AllowedRanges, and compose_idmap also checks
        // contains_zero() first so it still reports HostZeroForbidden specifically.
        assert!(!allowed_with_primary_zero.contains(HostGid(0)));
        assert_eq!(
            compose_idmap::<HostGid, PauseGid, ContainerGid>(
                &peer_with_host_zero,
                &[],
                &allowed_with_primary_zero
            ),
            Err(ComposeError::HostZeroForbidden)
        );

        // Scenario 2: misconfigured /etc/subgid contains 0 -> mapped axis with host 0 in inside
        let allowed_with_subid_zero =
            parse_subid_ranges(HostUid(1001), Some("ext"), HostGid(1001), "ext:0:1000\n").unwrap();
        assert!(!allowed_with_subid_zero.contains(HostGid(0)));
        assert!(allowed_with_subid_zero.contains_range(HostGid(1), 999));
        let peer_sub_zero = parse_proc_idmap::<PauseGid, HostGid>("0 0 100\n").unwrap();
        let req_in_zero = [PodmanMapExtent::new(ContainerGid(0), PauseGid(1), 10).unwrap()];
        assert_eq!(
            compose_idmap(&peer_sub_zero, &req_in_zero, &allowed_with_subid_zero),
            Err(ComposeError::HostZeroForbidden)
        );

        // Scenario 3: host 0 appears ONLY in outside (dst), not in inside (src)
        let req_out_zero = [PodmanMapExtent::new(ContainerGid(5), PauseGid(0), 5).unwrap()];
        assert_eq!(
            compose_idmap(&peer_sub_zero, &req_out_zero, &allowed_with_subid_zero),
            Err(ComposeError::HostZeroForbidden)
        );

        // Scenario 4: host 0 is in peer_map, but NOT touched by req_maps -> succeeds!
        let req_avoiding_zero = [PodmanMapExtent::new(ContainerGid(1), PauseGid(1), 50).unwrap()];
        let ok = compose_idmap(
            &peer_with_host_zero,
            &req_avoiding_zero,
            &allowed_with_primary_zero,
        )
        .unwrap();
        assert_eq!(
            ok.extents(),
            &[UserNsExtent::new(HostGid(165536), HostGid(165536), 50).unwrap()]
        );
    }

    #[test]
    fn enforces_allowed_ranges_and_unmapped_ids() {
        let peer_map = ext_peer_uid_map();
        let restricted_allowed =
            AllowedRanges::from_ranges(vec![IdRange::new(HostUid(165536), 100).unwrap()]);

        // Inside unauthorized (1001 not in restricted_allowed)
        let req_unauth_in = [PodmanMapExtent::new(ContainerUid(0), PauseUid(1), 1).unwrap()];
        assert_eq!(
            compose_idmap(&peer_map, &req_unauth_in, &restricted_allowed),
            Err(ComposeError::UnauthorizedInsideRange {
                start: 1001,
                len: 1
            })
        );

        // Outside unauthorized (165636 not in [165536, 165636))
        let req_unauth_out = [PodmanMapExtent::new(ContainerUid(1), PauseUid(101), 1).unwrap()];
        assert_eq!(
            compose_idmap(&peer_map, &req_unauth_out, &restricted_allowed),
            Err(ComposeError::UnauthorizedOutsideRange {
                start: 165636,
                len: 1,
            })
        );

        let full_allowed = ext_allowed_uids();

        // Unmapped source pause ID
        let req_bad_src = [PodmanMapExtent::new(ContainerUid(70000), PauseUid(1), 1).unwrap()];
        assert_eq!(
            compose_idmap(&peer_map, &req_bad_src, &full_allowed),
            Err(ComposeError::UnmappedSourcePauseId { id: 70000 })
        );

        // Unmapped target pause ID
        let req_bad_dst = [PodmanMapExtent::new(ContainerUid(1), PauseUid(70000), 1).unwrap()];
        assert_eq!(
            compose_idmap(&peer_map, &req_bad_dst, &full_allowed),
            Err(ComposeError::UnmappedTargetPauseId { id: 70000 })
        );
        assert_eq!(
            choose_worker_pause_id(&peer_map, &req_bad_dst),
            Err(ComposeError::UnmappedTargetPauseId { id: 70000 })
        );
    }

    #[test]
    fn rejects_overlapping_req_maps_before_splitting() {
        // Only pause ID 0 is mapped, so reaching the splitting loop would fail as unmapped instead.
        let peer_map = parse_proc_idmap::<PauseUid, HostUid>("0 1001 1\n").unwrap();
        let allowed = ext_allowed_uids();
        let inside =
            |first_start, first_len, second_start, second_len| ComposeError::OverlappingInside {
                first_start,
                first_len,
                second_start,
                second_len,
            };
        let outside =
            |first_start, first_len, second_start, second_len| ComposeError::OverlappingOutside {
                first_start,
                first_len,
                second_start,
                second_len,
            };

        // Each request is a list of (container start, pause start, len).
        type Triples = &'static [(u32, u32, u32)];
        let cases: [(&str, Triples, ComposeError); 8] = [
            (
                "container partial",
                &[(10, 100, 5), (14, 200, 5)],
                inside(10, 5, 14, 5),
            ),
            (
                "container contained",
                &[(10, 100, 9), (12, 200, 2)],
                inside(10, 9, 12, 2),
            ),
            (
                "container unsorted, not neighbours in the request",
                &[(14, 200, 5), (50, 300, 5), (10, 100, 5)],
                inside(10, 5, 14, 5),
            ),
            (
                "exact duplicate",
                &[(10, 100, 5), (10, 100, 5)],
                inside(10, 5, 10, 5),
            ),
            (
                "pause partial",
                &[(10, 100, 5), (20, 104, 5)],
                outside(100, 5, 104, 5),
            ),
            (
                "pause contained",
                &[(10, 100, 9), (20, 102, 2)],
                outside(100, 9, 102, 2),
            ),
            (
                "pause unsorted, not neighbours in the request",
                &[(10, 104, 5), (20, 300, 5), (30, 100, 5)],
                outside(100, 5, 104, 5),
            ),
            (
                "pause duplicate",
                &[(10, 100, 5), (20, 100, 5)],
                outside(100, 5, 100, 5),
            ),
        ];
        for (label, triples, expected) in cases {
            let req_maps: Vec<_> = triples
                .iter()
                .map(|&(c, p, len)| {
                    PodmanMapExtent::new(ContainerUid(c), PauseUid(p), len).unwrap()
                })
                .collect();
            assert_eq!(
                compose_idmap(&peer_map, &req_maps, &allowed),
                Err(expected),
                "{label}"
            );
        }
    }

    #[test]
    fn rejects_oversized_req_maps_before_any_other_check() {
        // Every extent is unmapped and a duplicate, so any later check would report that instead.
        let peer_map = parse_proc_idmap::<PauseUid, HostUid>("0 1001 1\n").unwrap();
        let extent = PodmanMapExtent::new(ContainerUid(10), PauseUid(100), 1).unwrap();
        assert_eq!(
            compose_idmap(
                &peer_map,
                &vec![extent; MAX_USERNS_EXTENTS + 1],
                &ext_allowed_uids()
            ),
            Err(ComposeError::TooManyExtents {
                count: MAX_USERNS_EXTENTS + 1,
                max: MAX_USERNS_EXTENTS,
            })
        );
    }

    #[test]
    fn enforces_340_extent_limit_after_splitting_and_coalescing() {
        let single = |id| PodmanMapExtent::new(ContainerUid(id), PauseUid(id), 1).unwrap();

        // Host IDs jump at pause ID 10, so the request spanning it splits into two extents that
        // cannot coalesce. The other requests have gaps between them and stay separate.
        let gapped_peer =
            parse_proc_idmap::<PauseUid, HostUid>("0 100000 10\n10 200000 10000\n").unwrap();
        let gapped_allowed = AllowedRanges::from_ranges(vec![
            IdRange::new(HostUid(100_000), 10).unwrap(),
            IdRange::new(HostUid(200_000), 10_000).unwrap(),
        ]);
        let mut req_maps = vec![PodmanMapExtent::new(ContainerUid(5), PauseUid(5), 10).unwrap()];
        req_maps.extend((0..MAX_USERNS_EXTENTS as u32 - 2).map(|i| single(20 + i * 2)));

        // 339 requests -> 340 extents
        let ok = compose_idmap(&gapped_peer, &req_maps, &gapped_allowed).unwrap();
        assert_eq!(ok.extents().len(), MAX_USERNS_EXTENTS);

        // 340 requests -> 341 extents
        req_maps.push(single(5000));
        assert_eq!(req_maps.len(), MAX_USERNS_EXTENTS);
        assert_eq!(
            compose_idmap(&gapped_peer, &req_maps, &gapped_allowed),
            Err(ComposeError::TooManyExtents {
                count: MAX_USERNS_EXTENTS + 1,
                max: MAX_USERNS_EXTENTS,
            })
        );

        // 340 adjacent requests (in reversed order!), one split at pause ID 10 -> 341 extents that
        // coalesce to 1, because host IDs are contiguous across the split.
        let contiguous_peer =
            parse_proc_idmap::<PauseUid, HostUid>("0 100000 10\n10 100010 9990\n").unwrap();
        let contiguous_allowed =
            AllowedRanges::from_ranges(vec![IdRange::new(HostUid(100_000), 10_000).unwrap()]);
        let adjacent: Vec<_> = (0..MAX_USERNS_EXTENTS as u32)
            .rev()
            .map(|i| {
                PodmanMapExtent::new(ContainerUid(1 + i * 2), PauseUid(1001 + i * 2), 2).unwrap()
            })
            .collect();
        let coalesced = compose_idmap(&contiguous_peer, &adjacent, &contiguous_allowed).unwrap();
        assert_eq!(
            coalesced.extents(),
            &[UserNsExtent::new(HostUid(100_001), HostUid(101_001), 680).unwrap()]
        );
    }

    #[test]
    fn compose_multi_extent_split_terminating_at_u32_max() {
        // Two adjacent pause extents reaching end_exclusive == u32::MAX (highest valid ID = u32::MAX - 1).
        let base = u32::MAX - 10;
        let mid = u32::MAX - 6;
        let peer_map = UserNsMap::new(vec![
            UserNsExtent::new(PauseUid(base), HostUid(10_000), 4).unwrap(),
            UserNsExtent::new(PauseUid(mid), HostUid(mid), 6).unwrap(),
        ])
        .unwrap();
        let allowed = AllowedRanges::from_ranges(vec![
            IdRange::new(HostUid(10_000), 4).unwrap(),
            IdRange::new(HostUid(mid), 6).unwrap(),
        ]);

        // Single req_map spanning across both peer_map extents and ending right at u32::MAX.
        let req_identity = [PodmanMapExtent::new(ContainerUid(base), PauseUid(base), 10).unwrap()];
        let composed_id = compose_idmap(&peer_map, &req_identity, &allowed).unwrap();
        assert_eq!(
            composed_id.extents(),
            &[
                UserNsExtent::new(HostUid(10_000), HostUid(10_000), 4).unwrap(),
                UserNsExtent::new(HostUid(mid), HostUid(mid), 6).unwrap(),
            ]
        );
        assert_eq!(
            composed_id.translate_inside(HostUid(u32::MAX - 1)),
            Some(HostUid(u32::MAX - 1))
        );
        assert_eq!(composed_id.translate_inside(HostUid(u32::MAX)), None);

        // Cross-split swap terminating at u32::MAX on both src (first half -> second half) and dst.
        let req_swap = [
            PodmanMapExtent::new(ContainerUid(base), PauseUid(u32::MAX - 5), 5).unwrap(),
            PodmanMapExtent::new(ContainerUid(u32::MAX - 5), PauseUid(base), 5).unwrap(),
        ];
        let composed_swap = compose_idmap(&peer_map, &req_swap, &allowed).unwrap();
        assert_eq!(
            composed_swap.extents(),
            &[
                UserNsExtent::new(HostUid(10_000), HostUid(u32::MAX - 5), 4).unwrap(),
                UserNsExtent::new(HostUid(mid), HostUid(u32::MAX - 1), 1).unwrap(),
                UserNsExtent::new(HostUid(u32::MAX - 5), HostUid(10_000), 4).unwrap(),
                UserNsExtent::new(HostUid(u32::MAX - 1), HostUid(mid), 1).unwrap(),
            ]
        );
        assert_eq!(
            composed_swap.translate_inside(HostUid(u32::MAX - 1)),
            Some(HostUid(mid))
        );
        assert_eq!(
            composed_swap.reverse_translate_outside(HostUid(u32::MAX - 1)),
            Some(HostUid(mid))
        );
    }

    #[test]
    fn compose_rejects_mid_extent_unmapped_gap_on_source_and_target() {
        // Pause ID 5 is unmapped (gap between [0, 5) and [6, 10)).
        let peer_map =
            parse_proc_idmap::<PauseUid, HostUid>("0 1000 5\n6 2000 4\n100 3000 10\n").unwrap();
        let allowed = AllowedRanges::from_ranges(vec![
            IdRange::new(HostUid(1000), 5).unwrap(),
            IdRange::new(HostUid(2000), 4).unwrap(),
            IdRange::new(HostUid(3000), 10).unwrap(),
        ]);

        // Source gap mid-extent: ctr [0, 10) hits unmapped pause 5 after processing [0, 5).
        let req_src_gap = [PodmanMapExtent::new(ContainerUid(0), PauseUid(100), 10).unwrap()];
        assert_eq!(
            compose_idmap(&peer_map, &req_src_gap, &allowed),
            Err(ComposeError::UnmappedSourcePauseId { id: 5 })
        );

        // Target gap mid-extent: pause [0, 10) hits unmapped pause 5 after processing [0, 5).
        let req_dst_gap = [PodmanMapExtent::new(ContainerUid(100), PauseUid(0), 10).unwrap()];
        assert_eq!(
            compose_idmap(&peer_map, &req_dst_gap, &allowed),
            Err(ComposeError::UnmappedTargetPauseId { id: 5 })
        );
    }

    /// Deterministic SplitMix64 PRNG for zero-dependency seeded differential tests.
    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn gen_range(&mut self, upper: u32) -> u32 {
            (self.next_u64() % u64::from(upper)) as u32
        }

        fn shuffle<T>(&mut self, slice: &mut [T]) {
            for i in (1..slice.len()).rev() {
                let j = (self.next_u64() as usize) % (i + 1);
                slice.swap(i, j);
            }
        }
    }

    #[test]
    fn differential_parity_against_naive_reference_mapper() {
        let mut rng = SplitMix64(0x5eed_cafe_1d3a_9001);

        let mut keep_id_swap_cases = 0usize;
        let mut shifted_slice_cases = 0usize;
        let mut unmapped_pause_zero_cases = 0usize;
        let mut identity_empty_req_cases = 0usize;
        let mut multi_extent_split_cases = 0usize;
        let mut coalesced_cases = 0usize;
        let mut unsorted_req_cases = 0usize;

        for iter in 0..300usize {
            // 1. Generate a random valid peer_map (1..=6 disjoint extents) with host IDs >= 1.
            let unmapped_pause_zero = iter % 5 == 0;
            let num_peer_extents = 1 + (rng.gen_range(5) as usize);

            let mut peer_extents = Vec::with_capacity(num_peer_extents);
            let mut next_pause: u32 = if unmapped_pause_zero {
                1 + rng.gen_range(10)
            } else {
                0
            };

            // Choose disjoint host ID blocks and shuffle them so peer_map host ranges
            // are non-monotonic while remaining strictly disjoint.
            let mut host_blocks: Vec<(u32, u32)> = Vec::with_capacity(num_peer_extents);
            let mut cursor = 1 + rng.gen_range(50);
            for i in 0..num_peer_extents {
                let len = if i == 0 && !unmapped_pause_zero && rng.gen_range(2) == 0 {
                    1 // realistic rootless pause `0 -> host_uid (len 1)`
                } else {
                    1 + rng.gen_range(25)
                };
                host_blocks.push((cursor, len));
                // Sometimes leave 0 gap (adjacent host ranges -> tests coalescing!) or positive gap.
                let gap = if rng.gen_range(3) == 0 {
                    0
                } else {
                    1 + rng.gen_range(20)
                };
                cursor += len + gap;
            }
            rng.shuffle(&mut host_blocks);

            for (i, &(host_start, len)) in host_blocks.iter().enumerate() {
                // Keep pause IDs contiguous most of the time so multi-extent splits happen often,
                // and occasionally introduce a gap.
                let pause_gap = if i == 0 || rng.gen_range(4) != 0 {
                    0
                } else {
                    1 + rng.gen_range(5)
                };
                next_pause += pause_gap;
                peer_extents.push(
                    UserNsExtent::new(PauseUid(next_pause), HostUid(host_start), len).unwrap(),
                );
                next_pause += len;
            }

            let peer_map = UserNsMap::new(peer_extents.clone()).unwrap();
            if !peer_map.contains_inside(PauseUid(0)) {
                unmapped_pause_zero_cases += 1;
            }

            // Build naive reference peer map & allowed ranges covering all host IDs in peer_map.
            let mut ref_peer: HashMap<u32, u32> = HashMap::new();
            let mut allowed_vec = Vec::new();
            let mut max_host = 0u32;
            for ext in peer_map.extents() {
                allowed_vec.push(ext.outside_range());
                for k in 0..ext.len() {
                    let h = ext.outside().raw() + k;
                    ref_peer.insert(ext.inside().raw() + k, h);
                    max_host = max_host.max(h);
                }
            }
            let allowed = AllowedRanges::from_ranges(allowed_vec);

            // Collect contiguous runs of mapped pause IDs to build valid req_maps.
            let mut mapped_pause: Vec<u32> = ref_peer.keys().copied().collect();
            mapped_pause.sort_unstable();

            // Find the longest contiguous prefix run starting from mapped_pause[0].
            let mut first_run_len = 1u32;
            while (first_run_len as usize) < mapped_pause.len()
                && mapped_pause[first_run_len as usize] == mapped_pause[0] + first_run_len
            {
                first_run_len += 1;
            }

            // 2. Choose scenario kind for req_maps.
            let mut req_maps: Vec<PodmanMapExtent<ContainerUid, PauseUid>> = Vec::new();
            let mode = iter % 6;
            match mode {
                0 => {
                    // Identity (empty req_maps)
                    identity_empty_req_cases += 1;
                }
                1 if !unmapped_pause_zero && first_run_len >= 4 => {
                    // keep-id-like swap: 0..k -> 1..k+1, k -> 0, k+1..n -> k+1..n
                    let k = 1 + rng.gen_range(first_run_len - 2);
                    req_maps.push(PodmanMapExtent::new(ContainerUid(0), PauseUid(1), k).unwrap());
                    req_maps.push(PodmanMapExtent::new(ContainerUid(k), PauseUid(0), 1).unwrap());
                    let tail = first_run_len - k - 1;
                    if tail > 0 {
                        req_maps.push(
                            PodmanMapExtent::new(ContainerUid(k + 1), PauseUid(k + 1), tail)
                                .unwrap(),
                        );
                    }
                    keep_id_swap_cases += 1;
                }
                2 if first_run_len >= 3 => {
                    // Shifted slice (e.g. --userns=auto): excludes first pause ID from dst
                    let start = mapped_pause[0];
                    let shift = 1 + rng.gen_range(first_run_len - 1);
                    let len = first_run_len - shift;
                    req_maps.push(
                        PodmanMapExtent::new(ContainerUid(start), PauseUid(start + shift), len)
                            .unwrap(),
                    );
                    shifted_slice_cases += 1;
                }
                3 if first_run_len >= 4 => {
                    // Deliberate small-piece fragmentation of a contiguous identity/shifted run
                    // to exercise sorting + coalescing.
                    let start = mapped_pause[0];
                    let mut pos = 0u32;
                    while pos < first_run_len {
                        let chunk = (1 + rng.gen_range(3)).min(first_run_len - pos);
                        req_maps.push(
                            PodmanMapExtent::new(
                                ContainerUid(start + pos),
                                PauseUid(start + pos),
                                chunk,
                            )
                            .unwrap(),
                        );
                        pos += chunk;
                    }
                    // Shuffle to force unsorted req_maps
                    if req_maps.len() >= 2 {
                        rng.shuffle(&mut req_maps);
                    }
                }
                _ => {
                    // Random bijective permutation of disjoint sub-slices within mapped_pause runs.
                    let mut runs: Vec<(u32, u32)> = Vec::new();
                    let mut i = 0;
                    while i < mapped_pause.len() {
                        let s = mapped_pause[i];
                        let mut l = 1u32;
                        while i + (l as usize) < mapped_pause.len()
                            && mapped_pause[i + (l as usize)] == s + l
                        {
                            l += 1;
                        }
                        runs.push((s, l));
                        i += l as usize;
                    }
                    // Split runs into equal-length small blocks and permute targets.
                    let mut blocks: Vec<(u32, u32)> = Vec::new();
                    for (s, l) in runs {
                        let mut off = 0;
                        while off < l {
                            let step = (1 + rng.gen_range(4)).min(l - off);
                            blocks.push((s + off, step));
                            off += step;
                        }
                    }
                    // Group blocks by length so we can permute equal-length blocks bijectively.
                    let mut by_len: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
                    for (s, l) in blocks {
                        by_len.entry(l).or_default().push(s);
                    }
                    for (len, srcs) in by_len {
                        let mut dsts = srcs.clone();
                        rng.shuffle(&mut dsts);
                        for (s, d) in srcs.into_iter().zip(dsts) {
                            // Randomly omit a few blocks to test partial mappings.
                            if req_maps.is_empty() || rng.gen_range(4) != 0 {
                                req_maps.push(
                                    PodmanMapExtent::new(ContainerUid(s), PauseUid(d), len)
                                        .unwrap(),
                                );
                            }
                        }
                    }
                    rng.shuffle(&mut req_maps);
                }
            }

            if req_maps
                .windows(2)
                .any(|w| w[0].ctr_start() > w[1].ctr_start())
            {
                unsorted_req_cases += 1;
            }

            // Count how many unmerged pieces the naive split produces to track splits & coalescing.
            let mut raw_piece_count = 0usize;
            let mut saw_split = false;
            if req_maps.is_empty() {
                raw_piece_count = peer_map.extents().len();
            } else {
                for req in &req_maps {
                    let mut pieces_for_req = 0usize;
                    let mut prev_src_ext = None;
                    let mut prev_dst_ext = None;
                    for k in 0..req.len() {
                        let se = peer_map
                            .find_extent_containing(PauseUid(req.ctr_start().raw() + k))
                            .unwrap();
                        let de = peer_map
                            .find_extent_containing(PauseUid(req.pause_start().raw() + k))
                            .unwrap();
                        if prev_src_ext != Some(se) || prev_dst_ext != Some(de) {
                            pieces_for_req += 1;
                            prev_src_ext = Some(se);
                            prev_dst_ext = Some(de);
                        }
                    }
                    if pieces_for_req > 1 {
                        saw_split = true;
                    }
                    raw_piece_count += pieces_for_req;
                }
            }
            if saw_split {
                multi_extent_split_cases += 1;
            }

            // 3. Compute naive point-by-point reference composed map (both directions).
            let mut ref_composed: BTreeMap<u32, u32> = BTreeMap::new();
            let mut ref_reverse: BTreeMap<u32, u32> = BTreeMap::new();
            if req_maps.is_empty() {
                for &h in ref_peer.values() {
                    assert!(ref_composed.insert(h, h).is_none());
                    assert!(ref_reverse.insert(h, h).is_none());
                }
            } else {
                for req in &req_maps {
                    for k in 0..req.len() {
                        let h_in = ref_peer[&(req.ctr_start().raw() + k)];
                        let h_out = ref_peer[&(req.pause_start().raw() + k)];
                        assert!(ref_composed.insert(h_in, h_out).is_none());
                        assert!(ref_reverse.insert(h_out, h_in).is_none());
                    }
                }
            }

            // 4. Run production compose_idmap & choose_worker_pause_id.
            let composed = compose_idmap(&peer_map, &req_maps, &allowed)
                .expect("valid randomized case must compose cleanly");

            if composed.extents().len() < raw_piece_count {
                coalesced_cases += 1;
            }

            // 5. Assert exact point-by-point parity across the full host ID domain + margins
            //    in BOTH forward and reverse directions (including unmapped IDs).
            for h in 0..=(max_host + 5) {
                assert_eq!(
                    composed.translate_inside(HostUid(h)),
                    ref_composed.get(&h).copied().map(HostUid),
                    "forward parity mismatch at host id {h} (iter {iter})"
                );
                assert_eq!(
                    composed.reverse_translate_outside(HostUid(h)),
                    ref_reverse.get(&h).copied().map(HostUid),
                    "reverse parity mismatch at host id {h} (iter {iter})"
                );
            }

            // 6. Assert sortedness, maximal coalescing, and format_proc_map round-trip.
            for pair in composed.extents().windows(2) {
                let (a, b) = (pair[0], pair[1]);
                assert!(a.inside_end_exclusive() <= u64::from(b.inside().raw()));
                assert!(
                    !(a.inside_end_exclusive() == u64::from(b.inside().raw())
                        && a.outside_end_exclusive() == u64::from(b.outside().raw())),
                    "adjacent coalescable extents were not merged (iter {iter})"
                );
            }
            let reparsed =
                parse_proc_idmap::<HostUid, HostUid>(&composed.format_proc_map()).unwrap();
            assert_eq!(reparsed.extents(), composed.extents());

            // 7. Assert choose_worker_pause_id matches naive reference rule AND its host ID
            //    is mapped in the composed outside codomain (required for ovl_make_workdir).
            let expected_worker_p = if req_maps.is_empty() {
                if ref_peer.contains_key(&0) {
                    PauseUid(0)
                } else {
                    PauseUid(mapped_pause[0])
                }
            } else {
                req_maps
                    .iter()
                    .find_map(|r| r.translate(ContainerUid(0)))
                    .unwrap_or_else(|| req_maps[0].pause_start())
            };
            let worker_p = choose_worker_pause_id(&peer_map, &req_maps).unwrap();
            assert_eq!(worker_p, expected_worker_p);
            let worker_host_id = peer_map.translate_inside(worker_p).unwrap();
            assert!(
                composed.reverse_translate_outside(worker_host_id).is_some(),
                "worker pause ID {worker_p} (host {worker_host_id}) not in composed outside codomain (iter {iter})"
            );
        }

        // Assert every simulated event kind actually occurred!
        assert!(keep_id_swap_cases > 0, "keep-id swap never occurred");
        assert!(shifted_slice_cases > 0, "shifted slice never occurred");
        assert!(
            unmapped_pause_zero_cases > 0,
            "unmapped pause-0 never occurred"
        );
        assert!(
            identity_empty_req_cases > 0,
            "identity/empty req_maps never occurred"
        );
        assert!(
            multi_extent_split_cases > 0,
            "multi-extent split never occurred"
        );
        assert!(coalesced_cases > 0, "coalescing never occurred");
        assert!(unsorted_req_cases > 0, "unsorted req_maps never occurred");
    }
}
