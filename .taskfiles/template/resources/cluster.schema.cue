package config

import (
	"net"
	"list"
)

#Config: {
	// Who this cluster is for. No default: an unmigrated config must fail here
	// rather than be rendered under an assumed profile.
	//   appliance  zero customer-supplied fields; single node; operator-managed
	//   full       expert operates it directly; today's behaviour
	deployment_profile: "appliance" | "full"

	// `prosumer` was removed 2026-09-16 (#158). It was in this enum for as long
	// as the enum existed, and **nothing ever read it**: every profile
	// comparison in the template — schema, `ks.yaml.j2`, `plugin.py` — asks only
	// whether the value is `appliance`, so `prosumer` and `full` rendered
	// byte-identically. A third name that produces the second name's cluster is
	// worse than two names, because README and cluster.sample.yaml described a
	// difference and people choose from descriptions.
	//
	// A config still carrying it now fails `cue vet` here, which is the point.
	// CUE's own message already names the value and where it came from:
	//
	//   deployment_profile: conflicting values "appliance" and "prosumer"
	//       cluster.schema.cue:13:22
	//       cluster.yaml:36:21
	//
	// An `if deployment_profile == "prosumer"` branch carrying a friendlier
	// sentence was written here and removed: the disjunction fails before any
	// `if` is evaluated, so that branch never ran. It would have been a guard
	// that cannot fire, which reads like coverage and is not. Measured, not
	// assumed — the hint never appeared in the output.

	// Where stateful data lives. Databases always want block storage regardless
	// of this — it selects what bulk media and file shares use.
	//
	//   local-path   node-local disk; correct on one node, pins on several
	//   nfs          NAS-backed
	//   replicated   Longhorn. Requires Talos system extensions on every node,
	//                which no manifest can install — see
	//                fleet-ops docs/operations/replicated-storage.md
	storage_backend: "local-path" | "nfs" | "replicated"

	// An appliance has no NAS to configure and nobody to configure it. It is
	// also a single node, where replication has nothing to replicate onto.
	if deployment_profile == "appliance" {
		storage_backend: "local-path"
	}
	// Replication across one node is a copy of a copy on the same disk: the
	// cost of Longhorn with none of the protection.
	if single_node == true {
		storage_backend: "local-path" | "nfs"
	}

	// Whether Longhorn is installed, independent of which tier bulk data uses.
	// `storage_backend: "replicated"` means "Longhorn, and it is also the bulk
	// tier"; this means "Longhorn is available" and leaves bulk where it is.
	//
	// A NAS-backed cluster with several nodes needs exactly that combination: the
	// NAS is right for bulk and wrong for a database, and the only class that is
	// block-backed without pinning the pod to one node is Longhorn. Expressing it
	// through storage_backend alone is not possible — that field also decides
	// whether nfs-subdir runs, so asking for Longhorn there takes the NAS away
	// from everything already on it.
	//
	// Installing it does not move any database onto it; that is db_storage_class
	// below, and it is a separate step because storageClassName is immutable and
	// moving means dump and restore.
	//
	// Defaults to whether storage_backend is "replicated" — declared here without
	// a value so the derivation lives in exactly one place (see plugin.py).
	replicated_storage?: bool

	// Same reasoning as storage_backend above: two replicas on one machine are
	// two copies of one disk.
	if single_node == true {
		replicated_storage?: false
	}

	// Where Longhorn writes its backups. Optional, and absent means no Longhorn
	// backups at all — which is what every cluster did before this existed.
	//
	// Longhorn's replica count survives a node dying. It does not survive
	// `kubectl delete pvc` or a corrupt table: both are replicated faithfully to
	// every replica. This is the only thing in the stack that does.
	//
	// A URL, not a bool, because the destination is per-cluster and unguessable
	// — it is a LAN NAS export that most clusters cannot reach, which is exactly
	// why it cannot be hardcoded in jg-base. Longhorn accepts nfs://, cifs://,
	// s3://, azblob:// and gcs://; only NFS is exercised here.
	//
	// jg-base derives the on/off selector from whether this is set, so there is
	// no second field to keep in agreement with it (see plugin.py).
	// Defaulted rather than optional, so the guard below can actually read it.
	// `longhorn_backup_target?: string` with `if longhorn_backup_target != _|_`
	// looks like the same thing and is not: that comparison never fires, and a
	// guard that never fires reads exactly like one that passes. Caught by
	// running the negative control instead of only the positive one.
	longhorn_backup_target: *"" | string

	// Backing up a Longhorn volume requires Longhorn.
	//
	// ⚠️ This catches HALF the problem and it is worth knowing which half.
	// It fires on the outright contradiction — a target together with an
	// explicit `replicated_storage: false` — measured: "conflicting values
	// true and false". It does NOT fire when `replicated_storage` is simply
	// absent, because defining an optional field is not a conflict, and
	// plugin.py derives `deploy_longhorn` from cluster.yaml rather than from
	// CUE's unified value, so this line changes nothing about the render.
	//
	// The absent case is the one that happens, and it is covered by
	// scripts/check-longhorn-backup.py against the rendered artifacts. Do not
	// read this block as the guard; it is the cheap half of one.
	if longhorn_backup_target != "" {
		replicated_storage: true
	}

	// Whether this cluster has exactly one node. Derived where it can be —
	// appliance is single by definition, and the manual path has an authoritative
	// node list — but an Omni-provisioned cluster renders `nodes: []`, so it must
	// declare this or be treated as having peers. Components that need peers
	// (a peer-to-peer image mirror, for one) are suspended when this is true.
	// NOT optional, and that is the fix for jgct#151. CUE refuses to reference an
	// optional field from a condition — `cannot reference optional field:
	// single_node` — so the two `if single_node == true` guards above died on
	// every config that did not set it, which is every `full`/`prosumer` config:
	// exactly the ones those guards exist for. `appliance` was unaffected only
	// because it is forced `true` below, which is why nobody saw it until a real
	// delivery. **A guard that errors instead of judging is not a guard.**
	//
	// ⚠️ The default is `false` and that is **narrower than `plugin.py`'s
	// fallback**, which also derives single-node from the node count on the
	// manual path. That arm cannot be mirrored here: `nodes` is not in this
	// schema's scope (measured 2026-09-15 — `reference "nodes" not found`). So
	// on `provisioning_path: "talos"` with one node and no explicit
	// `single_node`, the two guards above do **not** fire while `plugin.py`
	// still treats the cluster as single-node. Declare `single_node` on that
	// path rather than relying on either default.
	//
	// A CUE default never reaches makejinja — it reads `cluster.yaml` — so this
	// does not add the key to the rendered config. It only makes the value
	// concrete for validation.
	single_node: bool | *false

	// local-path volumes live in a directory on one node and the PV carries node
	// affinity to it. On a single node that is simply correct. On more than one
	// node it silently pins every stateful workload to whichever node first
	// scheduled it: the pod cannot be rescheduled elsewhere, and losing that node
	// loses both the data and the ability to restart. The cluster looks
	// replicated and is not.
	//
	// Set this only when that is understood and accepted. The real answer for a
	// multi-node cluster with no NAS is replicated block storage, which this
	// stack does not yet provide.
	accept_node_pinning?: bool

	if deployment_profile == "appliance" {
		single_node: true
	}

	// Extras that put a database on the node-local block tier rather than on
	// bulk storage. NFS does not honour the fsync and lock semantics a database
	// needs, so these land on `local-path` even when the cluster has a NAS —
	// which is the same node-pinning exposure as choosing `local-path` for
	// everything, arriving by a different route.
	#BlockTierExtras: [
		"claudecode/postgres",
		"default/mariadb",
		"default/postgres",
		"freepbx/freepbx",
	]

	// Which class the block tier uses. Node-local by default, but `longhorn`
	// once the cluster has replicated storage — that is the whole point of
	// running it, and leaving the database on local-path would keep it pinned.
	//
	// A cluster whose database is still on NFS names that class here until it
	// can be dumped and restored — a PVC's storageClassName is immutable, so
	// the move is not something a re-render can perform.
	// Deliberately one default, not one per backend. Deploying Longhorn does
	// not move the database onto it — that is an explicit `db_storage_class:
	// "longhorn"`. Forgetting is not silent: the database is still on a
	// node-local class, so the pinning acknowledgement below fires and asks
	// about exactly the thing that was forgotten.
	db_storage_class: *"local-path" | string & !=""

	// One app's block-tier class, overriding db_storage_class for that app alone
	// (ferry133/jg-extras#49). Each key renders `<KEY>_STORAGE_CLASS` into
	// cluster-secrets; each PVC reads `${<APP>_STORAGE_CLASS:=${DB_STORAGE_CLASS}}`.
	//
	// Why it exists: `storageClassName` on a bound claim is immutable, so with
	// db_storage_class as the only switch the push that moved ONE app's volume
	// made every other app holding a block-tier PVC fail its dry-run with
	// `spec is immutable` (jcom 2026-12-19, five Kustomizations at once).
	//
	// A key that is not written renders nothing — not db_storage_class's value.
	// Writing the default out would put the shared switch back. Closed: a
	// misspelt key is refused here rather than silently moving nothing.
	//
	// Deliberately NOT inputs: the default StorageClass (jgct#257) still comes
	// from db_storage_class alone, so moving one app does not change what every
	// unnamed PVC gets; and claudecode_config_storage_class still follows
	// db_storage_class when unset.
	storage_class_overrides: {
		claudecode_db?:  #BlockClass
		chamber?:        #BlockClass
		// factory's PVC (`factory/factory`; the HelmRelease's persistence
		// key is claude-config). Unset is local-path, NOT db_storage_class
		// (ferry133/jg-extras#59).
		factory?:        #BlockClass
		freepbx?:        #BlockClass
		// freepbx's mariadb-data alone; unset falls back to `freepbx`, then
		// db_storage_class — so the seven bound freepbx PVCs stay put when only
		// the database moves (ferry133/jg-extras#55).
		freepbx_mariadb?: #BlockClass
		hindsight?:      #BlockClass
		homebridge?:     #BlockClass
		home_assistant?: #BlockClass
		linebot?:        #BlockClass
		mariadb?:        #BlockClass
		mqtt?:           #BlockClass
		// omni-local. Unset is local-path, NOT db_storage_class (jg-extras#55).
		omni?:           #BlockClass
		postgres?:       #BlockClass
		rakazo?:         #BlockClass
		synophoto?:      #BlockClass
	}
	#BlockClass: "local-path" | "longhorn"
	// claude-code's config PVC — ~/.claude and the keyring it holds, one volume
	// because a token and the keyring holding it have no reason to be apart.
	//
	// Defaults to db_storage_class — the block tier — since 2026-09-05 (#76):
	// claude's auto memory and the keyring never live on NFS. This comment said
	// `default_storage_class` until 2026-09-23 and had been false since #76
	// landed; `plugin.py`'s setdefault and
	// `scripts/check-claude-config-storage-default.py` were the true copies, and
	// `#191` was written quoting this one. The corrected reading is measured, not
	// re-read: on an NFS cluster with nothing declared the render produces
	// default=sc-nas, db=local-path, config=local-path.
	//
	// `storageClassName` is immutable, so pointing a default somewhere else does
	// not migrate a cluster, it renders a PVC the cluster cannot accept. Naming
	// a class here is how a cluster records where it is — including recording
	// that it has not moved yet.
	claudecode_config_storage_class?: string & !=""
	// Whether the workspace PVC is rendered at all. Default true.
	//
	// ⚠️ false REMOVES the PVC from the release. On the NFS class the
	// provisioner archives rather than deletes; on local-path and
	// longhorn-static the reclaim policy is Delete and nothing catches it.
	claudecode_workspace?: bool
	// claude-code's workspace PVC (20Gi, /home/claude/workspace). Defaults to
	// default_storage_class — the bulk tier, which is what it was before this
	// field existed, so an existing cluster that does not name it renders
	// byte-identically (#191).
	//
	// It exists because that default is not safe to FOLLOW. `storageClassName`
	// is immutable on a bound claim, so flipping storage_backend on a cluster
	// that already has a workspace PVC does not migrate it — the helm upgrade
	// fails `spec is immutable after creation`, retries three times, and the
	// HelmRelease stops converging for good. Measured on the bench 2026-09-22
	// (`#191`): local-path → longhorn wedged `claudecode/im` exactly that way;
	// Helm rolled back so nothing stopped serving, which is why the only symptom
	// is a Kustomization that never goes Ready again.
	//
	// So a cluster deploying Longhorn under an existing workspace pins the
	// workspace here, at its CURRENT class, and moves it later out of band if it
	// wants to. There is no migration procedure for this PVC yet — fleet-ops
	// `docs/operations/node-scaling.md` A5 records that, and it is not this
	// field's job to invent one.
	//
	// ⚠️ Today this field reaches EXTRA instances only (claude_instances). The
	// default `im` takes its workspace class from jg-base's static HelmRelease,
	// which still reads ${DEFAULT_STORAGE_CLASS} — see the note on
	// CLAUDECODE_WORKSPACE_STORAGE_CLASS in
	// templates/config/kubernetes/components/sops/cluster-secrets.sops.yaml.j2
	// for the ordering that changes that, and ferry133/jg-base#136.
	claudecode_workspace_storage_class?: string & !=""

	// Whether anything in this cluster lands on a node-local class. This, and
	// not `storage_backend`, is what the acknowledgement below has to be keyed
	// on: a NAS-backed cluster running a database is pinned just as hard, and
	// asking about the default class would wave it through. Equally, a cluster
	// that has deliberately parked its database on NFS is pinning nothing, and
	// should not be asked to acknowledge what is not happening.
	// `longhorn` is block-backed AND replicated, so it is the one block class
	// that does not pin. Deploying replicated storage is therefore what lifts
	// the acknowledgement, which is the correct incentive.
	_uses_node_local: (storage_backend == "local-path") ||
		(db_storage_class == "local-path" &&
			len([for e in extras if list.Contains(#BlockTierExtras, e) {e}]) > 0) ||
		// An app moved back onto local-path by storage_class_overrides is pinned
		// as hard as the database tier would be (ferry133/jg-extras#49).
		len([for _, v in storage_class_overrides if v == "local-path" {v}]) > 0

	if _uses_node_local {
		single_node: bool
		if single_node == false {
			// Not plain `true`: an unresolved value is what makes an absent field
			// fail validation, and asserting the value here would let CUE satisfy
			// the requirement on the reader's behalf. Measured, not assumed
			// (jgct#162): schema `x: true` against data with no `x` exits 0.
			//
			// `matchN` and not `bool` plus `if … == false { _|_ }` (jgct#162):
			// the three outcomes are identical — absent fails, `false` fails,
			// `true` passes — but that form named no field in either failure.
			// An absent field read `non-concrete value bool in operand to ==`
			// and a `false` one read `explicit error (_|_ literal) in source`,
			// each followed only by line numbers in this file, so the operator
			// had to read the schema to learn which box he left empty. `matchN`
			// is a validator, so it stays unresolved while an absent field is
			// still absent, and both messages now start with the field name —
			// the same property `backup_r2_bucket: string & !=""` has always had.
			// A `!=` bound would be the obvious analogue and does not work here:
			// `!=false` rejects `true` as well, because the bound's own operand
			// must be ordered and a bool is not.
			accept_node_pinning: bool & matchN(1, [true])
		}
	}

	// How this cluster's machines are provisioned. Declared rather than inferred:
	// nodes.yaml is materialised automatically for every repo (makejinja aborts on
	// a missing data file), so its presence proves nothing about the path.
	provisioning_path: "omni" | "talos"

	// The manual path needs per-node IP, NIC and disk selectors that a zero-IT
	// customer cannot supply, so reject the combination at validation time
	// instead of failing later during bootstrap.
	if deployment_profile == "appliance" {
		provisioning_path: "omni"
	}

	// Omni supplies the machine config, so a node list there is meaningless and
	// would silently render an unused talconfig. The manual path needs at least one.
	if provisioning_path == "omni" {
		nodes: []
	}
	if provisioning_path == "talos" {
		nodes: list.MinItems(1)
	}

	node_cidr: net.IPCIDR & !=cluster_pod_cidr & !=cluster_svc_cidr
	node_dns_servers?: [...net.IPv4]
	node_ntp_servers?: [...net.IPv4]
	node_default_gateway?: net.IPv4 & !=""
	node_vlan_tag?: string & !=""
	cluster_pod_cidr: *"10.42.0.0/16" | net.IPCIDR & !=node_cidr & !=cluster_svc_cidr
	// No default: the correct value differs per provisioning path (manual Talos
	// clusters use 10.43.0.0/16, Omni-provisioned clusters 10.96.0.0/12), and
	// coredns_cluster_ip is derived from it. Guessing wrong yields a coredns
	// clusterIP outside the service CIDR, which fails only after the cluster is
	// up — so require it and fail in `cue vet` instead.
	cluster_svc_cidr: net.IPCIDR & !=node_cidr & !=cluster_pod_cidr
	cluster_api_tls_sans?: [...net.FQDN]

	// LoadBalancer / VIP addresses.
	//
	// Under `appliance` these are not declared at all: the single LAN-facing
	// address is discovered at runtime (see the lan-address-allocation spec),
	// envoy-external needs no LoadBalancer because cloudflared reaches it by
	// in-cluster DNS name, and the API is reached through the Omni proxy.
	// Declaring them there would be a value nothing reads.
	cluster_api_addr?:         net.IPv4
	cluster_gateway_addr?:     net.IPv4
	cluster_dns_gateway_addr?: net.IPv4
	cloudflare_gateway_addr?:  net.IPv4

	if deployment_profile != "appliance" {
		// ⚠️ `cluster_api_addr` is required on the **talos** path only — jgct#188.
		//
		// The sentence above ("the API is reached through the Omni proxy") is
		// the right reason attached to the wrong axis. It is true of
		// `provisioning_path: "omni"`, not of `deployment_profile:
		// "appliance"` — a `full` + `omni` cluster reaches the API through the
		// same proxy, renders no talconfig and gets no VIP, and was still
		// being asked for an address.
		//
		// Measured on `031769b` before changing it: the only consumers are in
		// `talconfig.yaml.j2` (endpoint, certSANs, two VIPs — all talos-path),
		// plus `cluster-secrets.sops.yaml.j2` copying it into a Secret that
		// nothing substitutes. jg-base has two mentions and neither is a
		// consumer; `scripts/check-sample-subset-claim.sh` says so in words.
		// Positive control for that grep: `CLUSTER_GATEWAY_ADDR`, 4 hits.
		//
		// Declaring it on the omni path stays **allowed**, only not required:
		// every `full` + `omni` repo that exists today has a value there, and
		// rejecting it (the `matchN(0, [_])` treatment appliance gets) would
		// fail their next `task configure` over a field that harms nothing.
		if provisioning_path == "talos" {
			cluster_api_addr: net.IPv4
			// The distinctness clauses that mention it live here too: on the
			// omni path the field may be absent, and `!=cluster_api_addr`
			// against an absent optional is the jgct#151 shape — it fails
			// with `non-concrete value cluster_api_addr for bound !=`, which
			// names the *other* three fields and never the missing one.
			cluster_gateway_addr:     net.IPv4 & !=cluster_api_addr
			cluster_dns_gateway_addr: net.IPv4 & !=cluster_api_addr
			cloudflare_gateway_addr:  net.IPv4 & !=cluster_api_addr
		}
		// Why these three must differ, and what would have to change to relax
		// it — jgct#188 (2), asked by the person who hit it while turning a
		// one-box appliance into two nodes.
		//
		// **They are not "one address per service".** `envoy-internal`,
		// `k8s-gateway` and `mqtt` already share ONE address through Cilium's
		// `lbipam.cilium.io/sharing-key` — their ports do not overlap, and
		// `lan_shared_addr` is `Opt-in` on every profile, not just appliance.
		// `check-lb-pool-render.py` has carried a `deployment_profile: "full"`
		// case for exactly that since before this comment existed. So the
		// sharing mechanism is not something `full` lacks.
		//
		// What `full` cannot share is `envoy-external`: it listens on the same
		// 80/443 as `envoy-internal`, so Cilium refuses to put them on one
		// address (jg-base's lan-address/README states the rule; the ports are
		// the reason, and they are a property of the workloads).
		//
		// **So the honest status of these three `!=` clauses is: nobody has
		// measured whether collapsing the two internal ones is accepted, and
		// until someone does, distinct is what the schema can defend.** That
		// is a weaker claim than "forbidden", and writing the weaker one is the
		// point — the next person to ask deserves the reason rather than the
		// silence this block used to offer.
		//
		// ⚠️ One measurement landed while this was being written and it makes
		// the relaxation harder, not easier (`[5fe39a]`, jg-jiahd, Cilium
		// v1.19.1, 2026-09-24): an address L2-announced by ANOTHER node reads
		// **TAKEN** to `arping -D`, the same probe `lan-address-probe` uses.
		// Controls were complete — router TAKEN, two sibling nodes TAKEN (so
		// the instrument sees across nodes), the observer's own address FREE,
		// unused addresses FREE. Anything that hands these addresses to
		// discovery has to survive that, and jgct#190 is where that is being
		// worked out.
		cluster_gateway_addr:     net.IPv4 & !=cluster_dns_gateway_addr & !=cloudflare_gateway_addr
		cluster_dns_gateway_addr: net.IPv4 & !=cluster_gateway_addr & !=cloudflare_gateway_addr
		cloudflare_gateway_addr:  net.IPv4 & !=cluster_gateway_addr & !=cluster_dns_gateway_addr
	}

	// Setting one of these on an appliance is a mistake worth catching: it looks
	// like it configures something but nothing reads it.
	//
	// `matchN(0, [_])` and not `_|_` (jgct#164). Both reject the field; they
	// differ in what the operator is told. `_|_` produced the whole message:
	//
	//     explicit error (_|_ literal) in source:
	//         ./cluster.schema.cue:288:30
	//
	// — a schema line number and no field name, so the operator had to open
	// this file to learn which of the five he had filled in. `matchN` names it:
	//
	//     cluster_api_addr: invalid value "10.9.9.2" (does not satisfy matchN):
	//         1 matched, expected 0
	//
	// Measured on 2026-09-16 against `main` 9597b32d with cue v0.15.4 (the
	// version pinned in .mise.toml), one legal appliance config plus exactly
	// one forbidden field, five times. Before: four fields named nothing, and
	// `mqtt_lb_ip` named itself. After: all five name themselves.
	//
	// ⚠️ `mqtt_lb_ip` was NOT the one that already worked. It named itself by
	// accident: its second declaration further down carries `& !=""`, and the
	// `_|_` poisoned that bound's left operand, which incidentally printed the
	// field name. A throwaway mutation removing that `& !=""` dropped it to
	// zero field names like the other four — so the one case that looked
	// correct was one unrelated edit away from silently joining them. With
	// `matchN` the same mutation leaves it naming itself: the guard now stands
	// on its own. That bound is another field's constraint in another block
	// and is deliberately left alone; the mutation was an experiment, not a
	// change.
	//
	// Both directions were exercised. Making the guard unconditional (so it
	// also applies to `full`, where four of these are REQUIRED) turns the
	// legal-`full` control red — which is what says that control can fail at
	// all. A guard that cannot over-fire has an untested negative control.
	if deployment_profile == "appliance" {
		cluster_api_addr?:         matchN(0, [_])
		cluster_gateway_addr?:     matchN(0, [_])
		cluster_dns_gateway_addr?: matchN(0, [_])
		cloudflare_gateway_addr?:  matchN(0, [_])
		mqtt_lb_ip?:               matchN(0, [_])
	}
	repository_name: string & !="" & !="ferry133/xxxxxx" & !="ferry133/jg-base"
	repository_branch?: string & !=""
	repository_visibility?: *"public" | "private"
	// Where this cluster's shared base manifests come from. Defaulted, not
	// optional: every cluster has an answer, and the default is the fleet's.
	//
	// A cluster whose owner takes over maintenance points these at their own
	// fork; a cluster that wants to stop tracking `main` pins a tag or a commit.
	// Nothing else about the rendered Flux tree may change with them — see
	// ks.yaml.j2 for why renaming the GitRepository tears the cluster down.
	base_repo_url: *"https://github.com/ferry133/jg-base" | string & !=""
	base_repo_ref: *"main" | string & !=""
	// Which Flux ref field `base_repo_ref` lands in. Declared rather than
	// inferred: a tag and a branch are both just strings, and guessing wrong
	// produces a GitRepository that reconciles something other than what the
	// operator named — which reads exactly like it worked.
	base_repo_ref_kind: *"branch" | "tag" | "semver" | "commit"
	// Where the OPTIONAL apps (`extras`) come from, since they moved out of
	// jg-base into their own repo (fleet-ops root `split-extras-repo`, D1/D4/D6;
	// jgct#217). Same shape and defaulting as base_repo_*, pinned separately so
	// an extras release never moves the base. The default is SSH: jg-extras is
	// private (ferry133, 2026-10-18), so Flux authenticates with a per-cluster
	// read-only deploy key (`jg-extras.deploy.key` in this directory).
	extras_repo_url: *"ssh://git@github.com/ferry133/jg-extras.git" | string & !=""
	extras_repo_ref: *"main" | string & !=""
	extras_repo_ref_kind: *"branch" | "tag" | "semver" | "commit"
	cloudflare_domain: net.FQDN
	cloudflare_token: string
	// How cloudflared reaches Cloudflare's edge.
	//
	// Default "quic" is UDP 7844. Some networks — measured on jg-jiahd — block
	// outbound UDP while TCP 443 works, and cloudflared then CrashLoopBackOffs
	// with `Failed to dial a quic connection: timeout: handshake did not complete
	// in time`. It is not a token problem and rotating the token does not help;
	// it produces a new credential and the identical crash.
	//
	// This exists as a field because the documented fix used to be a nested
	// patch pasted by hand into this repo's rendered ks.yaml — which meant the
	// repair lived only in whichever clone someone had pasted it into, and the
	// next `task configure` by anyone else silently undid it. A value survives a
	// re-render; an edit to a generated file does not.
	//
	// Left per-cluster rather than changed in jg-base: every other cluster's QUIC
	// works, and http2 carries a real bandwidth cost.
	cloudflare_tunnel_transport?: "quic" | "http2"
	github_webhook_token?: string & !=""
	// Cilium native routing instead of the default vxlan tunnel.
	//
	// A cluster that hosts Omni needs this: SideroLink carries WireGuard over
	// the pod network, and vxlan's 1370-byte pod MTU is too small for it — the
	// tunnel fails with `sendmmsg: message too long`. Removing the encapsulation
	// allows MTU 1500 and makes DSR load balancing usable, which vxlan does not
	// support.
	//
	// Requires every node on one L2 segment: native routing installs direct
	// routes to each node's pod CIDR rather than encapsulating between them.
	// Can be removed when the cluster no longer hosts Omni, or when SideroLink
	// stops needing more than 1370 bytes.
	cilium_native_routing?: bool

	// NAS — only meaningful when bulk storage is NFS-backed. nas_coding_path
	// stays optional even then: without it the claude-code workspace falls back
	// to the profile's default storage class.
	nas_server?: net.IPv4 & !=""
	nas_path?: string & !=""
	// ⚠️ UNCONSUMED since the claude-code `coding` mount was removed. Kept
	// because three cluster.yaml files declare it and deleting the field would
	// fail their next `cue vet` over a value that harms nothing. NAS_CODING_PATH
	// is still rendered into cluster-secrets and still read by nobody.
	nas_coding_path?: string & !=""

	if storage_backend == "nfs" {
		nas_server: net.IPv4 & !=""
		nas_path: string & !=""
	}
	cluster_name: string & !=""
	coredns_cluster_ip?: net.IPv4


	// Off-site backup. A single-node appliance on local disk has no redundancy,
	// so losing the disk loses the database and the agent's accumulated context.
	// Required there rather than opt-in: rendering a cluster whose data is
	// unprotected should not be possible.
	// `backup_r2_endpoint` is declared again (jgct#182). jgct#180 made it a
	// constant in the template and this block rejected it with `field not
	// allowed`; that lasted two hours. There are two stores, and which one a
	// cluster uses is decided per site — so the host cannot live in the
	// template, and this field is where it arrives.
	backup_r2_bucket?: string & !=""
	backup_r2_endpoint?: string & !=""
	backup_r2_access_key_id?: string & !=""
	backup_r2_secret_access_key?: string & !=""

	// Whether age.key has been escrowed somewhere outside this cluster.
	//
	// Backups are encrypted to the cluster's own public key, so age.key is the
	// only thing that can read them. On a single-node appliance it lives on the
	// one disk whose failure the backups exist to survive — an unescrowed key
	// means the backups are ciphertext nobody can open, which is worse than no
	// backups because it looks like protection.
	//
	// Declared rather than defaulted, for the same reason as
	// accept_node_pinning: a default would answer on the operator's behalf.
	age_key_escrowed?: bool

	if deployment_profile == "appliance" {
		// An absent field must fail validation, and the message must say which
		// field. See accept_node_pinning above for why this is neither plain
		// `true` nor `bool` plus `if … == false { _|_ }` (jgct#162).
		age_key_escrowed: bool & matchN(1, [true])
		backup_r2_bucket: string & !=""
		backup_r2_endpoint: string & !=""
		backup_r2_access_key_id: string & !=""
		backup_r2_secret_access_key: string & !=""
	}
	// Defaulted rather than optional so the block-tier test above can read it
	// unconditionally.
	extras: *[] | [...string]
	freepbx_mysql_root_password?: string & !=""
	freepbx_mysql_password?: string & !=""
	claudecode_postgres_password?: string & !=""
	// DEPRECATED 2026-09-06 (jgct#85): the URL is DERIVED by plugin.py from
	// claudecode_postgres_password and this field is ignored (plugin overwrites
	// it). Kept optional so existing cluster.yaml files still setting it do not
	// fail cue vet; drop it at next edit.
	claude_code_database_url?: string
	// claudecode/claude-code EXTRA instances. The default `im` is a static
	// base app in jg-base since 2026-09-06 — it deploys on every re-rendered
	// cluster with no field set here, and "im" in this list is a render error
	// (it would fight the base HelmRelease over the same object name; rename
	// the instance instead).
	claude_instances?: [...string]
	// Which EXTRA claude-code instances stay running (the base im always
	// does). Unset means: the one instance if claude_instances names exactly
	// one, and NOTHING if it names more than one — the render refuses to pick
	// and says so on stderr (#57). Each is a root shell with cluster-admin
	// RBAC that the tunnel exposes, so a cluster that wants a specific one
	// standing names it here. Scaling by hand instead works until the next
	// reconcile and then disappears without an apparent cause.
	//
	// The value lives in templates/scripts/plugin.py (DEFAULT_CLAUDE_INSTANCES
	// and the rule beside it). Deliberately not restated here: this comment read
	// "Empty by default" and stayed readable for a day after that stopped being
	// true — the same defect #57 is about, one layer up.
	claude_code_always_on?: [...string]
	// Auth0 OIDC login in front of every claude-code instance. Defaults to true
	// at render time. When on, the gitignored auth0.json IS REQUIRED: since
	// 2026-09-06 (jgct#84) it holds the FACTORY tenant that gates the base im,
	// the factory's support agent shipped on every cluster. The customer values
	// below are required only when this cluster names its own extra instances.
	//
	// Setting it false does two things: swaps jg-base's claude-code-im to its
	// empty disabled path (the base im hardwires the Auth0 sidecar, so a
	// basic-auth base im cannot exist — Flux prunes it, the retain:true PVCs
	// survive), and falls back to ttyd basic auth for the cluster's own
	// claude_instances, which then needs ttyd_credential — checked by
	// scripts/check-claudecode-auth.py.
	claudecode_auth0?: bool
	// Only used when claudecode_auth0 is false. Strength is checked by
	// scripts/check-claudecode-auth.py, not here: a CUE constraint prints the
	// offending value in its error, and a check that leaks the credential into
	// a terminal and CI log to complain about it is worse than no check.
	ttyd_credential?: string & !=""
	// The CUSTOMER's Auth0 tenant, for the extra instances this cluster names in
	// claude_instances (2026-08-25 ruling, narrowed by jgct#84). Required when
	// there IS such an instance, not otherwise — the base im is gated by the
	// factory tenant in auth0.json, so a cluster with claude_instances: [] needs
	// none of these. Enforced in plugin.py rather than here: a CUE condition on
	// an optional bool is not concrete and `cue vet` reports it against an
	// unrelated field (measured on node_cidr, jgct#51).
	//
	// Never inherited from auth0.json. That file is the factory tenant now, and
	// inheriting from it would put a customer's terminal behind the factory
	// gate — the mirror image of the defect jgct#64 closed.
	claudecode_auth0_domain?: string & !=""
	claudecode_auth0_client_id?: string & !=""
	claudecode_auth0_client_secret?: string & !=""
	// REFUSED since 2026-09-06 (jgct#84): plugin.py raises if this is set. It
	// meant "take the customer values out of auth0.json", and auth0.json is now
	// the factory tenant — obeying it would put a customer instance behind the
	// factory gate. Kept in the schema so an old cluster.yaml fails with that
	// explanation instead of `cue vet`'s "field not allowed".
	claudecode_auth0_shared?: bool
	// Derived from age.key + cluster_name at render time when absent, so it is
	// stable across renders and distinct per cluster. Leaving it unset is the
	// good case — the derivation has always emitted the shape oauth2-proxy
	// wants, and every value it has ever refused was one a human wrote.
	//
	// The format rule is in scripts/check-claudecode-auth.py, not here, for the
	// same reason as ttyd_credential above: `cue vet` prints the offending
	// value in its error (measured — a mismatching secret came back verbatim in
	// the message), so a CUE constraint would put this secret in a terminal and
	// a CI log in order to complain about it.
	claudecode_oauth2_cookie_secret?: string & !=""
	claudecode_allowed_emails?: string & !=""
	// Per-instance override of the line above, keyed by instance name. Absent
	// keys inherit the global list, so a cluster that sets only the global
	// field renders exactly what it rendered before.
	//
	// Exists because the allowlist is the one layer of separation between two
	// instances on a cluster that was NOT per-instance: each already has its
	// own config and workspace PVC, hence its own ~/.claude, keyring, login and
	// history. One shared door undoes all of that.
	//
	// A key that is not in claude_instances fails the render — see plugin.py.
	// CUE cannot express that cross-check against a field it may only see
	// defaulted, and an override that silently does nothing is exactly the
	// failure this field exists to prevent.
	claudecode_allowed_emails_by_instance?: [string]: string & !=""
	talos_mcp_config?: string & !=""
	talos_mcp_sa_key?: string & !=""
	talos_mcp_omni_endpoint?: string & !=""
	// When talos_mcp_sa_key expires, YYYY-MM-DD: the expiry picked when the
	// service account was created (step 1 of the talos-mcp notes in
	// cluster.sample.yaml). jg-base's daily-check row 24 reads it and warns 30
	// days out (ferry133/fleet-ops#11). A date, not a credential, so a format
	// constraint here cannot print anything sensitive. plugin.py refuses a key
	// without a date, and a date without a key.
	talos_mcp_sa_key_expires?: =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
	// The same sidecar's OPTIONAL second credential (jg-base
	// im-onsite-operator-tools): a direct-LAN talosconfig with role ceiling
	// os:operator, minted ONCE per cluster by fleet-ops's
	// `talos-operator-credential mint` (an Omni break-glass) and written here
	// file-to-file -- never typed by hand. Unlike talos_mcp_config it carries
	// its own client cert AND key, so it IS a credential. No constraint beyond
	// non-empty: cue vet echoes the value it rejects, and this value holds a
	// private key. No *_expires twin: the expiry is in the certificate, and
	// both the sidecar and the skill's `verify` read it from there.
	talos_operator_config?: string & !=""
	// The netdev-mcp sidecar on the base im (jgct#249, ferry133/jg-base#222):
	// this cluster's UniFi console, read as a View Only local account and -- only with
	// the second group -- written through a restricted operator account.
	// Recording the console moves claude-code-im to jg-base's im/netdev path.
	// Each group is all-or-nothing and the writer needs the reader; plugin.py
	// enforces both, since a CUE condition on optional fields is not concrete
	// (the claudecode_auth0_* note above).
	//
	// No format constraint on the credential fields: cue vet echoes the value
	// it rejects. The URL, repo and probes are not secrets, so they get one.
	// https only -- the server refuses http and has no switch to turn TLS
	// verification off.
	unifi_controller_url?: string & =~"^https://[^/\\s]+"
	// Defaults to `default` in jg-base; set only for a non-default site.
	unifi_site?:           string & !=""
	// PEM: the console's certificate, or the CA that signed it. Not a secret,
	// but it travels with the reader's login in Secret unifi-reader.
	unifi_ca_cert?:        string & !=""
	// The reader signs in as a View Only LOCAL account on the console, not
	// with an API key (jgct#261, ferry133 2026-11-13). Measured on FAC1: an
	// API key is created by the account that owns it, the View Only account
	// cannot create one, and the owner-made "reader" key could write. So the
	// console has no read-only key; the read-only credential is the account.
	// unifi_reader_key is gone: this schema is closed, so a cluster.yaml that
	// still sets it fails here, by name.
	unifi_reader_user?:     string & !=""
	unifi_reader_password?: string & !=""
	// The write release. Set only where the root gates allow the operator:
	// a throwaway cluster first; jcom after a reader-only week and ferry133's nod.
	unifi_operator_user?:     string & !=""
	unifi_operator_password?: string & !=""
	// The private ticket repo the sidecar files a ticket in before each write,
	// and a token that can only open, comment on and close issues there.
	im_fac_ticket_repo?:  string & =~"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"
	im_fac_ticket_token?: string & !=""
	// Exactly three outside-reachability targets on three different paths
	// (root D3: GitHub API, company MinIO, public DNS), each `https://host/path`
	// or `host:port`. Per cluster, not a template constant: which MinIO answers
	// depends on the site -- minio.janncot.com does not resolve from FAC1's LAN
	// (split horizon), the same reason backup_r2_endpoint is per cluster.
	netdev_outside_probes?: [#NetdevProbe, #NetdevProbe, #NetdevProbe]
	// The base im's long-lived Home Assistant access token (jgct#237), minted
	// inside HA for its `im` user by the fleet-ops skill `ha-im-credential`.
	// Needs an app_repos entry with ha_app (plugin.py), and is meant to be
	// added only after that HA runs. No format constraint: cue vet echoes the
	// value it rejects.
	ha_im_token?: string & !=""
	// im's chamber identity (jgct#263, jg-base#248; ferry133 2026-11-22).
	// off (the default) renders nothing. observe/deliver connect the base im
	// to chamber through jg-base's im/chamber component and set CHAMBER_MODE.
	// plugin.py refuses a mode other than off on an im/disabled cluster.
	chamber_mode?: "off" | "observe" | "deliver"
	// Keep the base im's terminal session running with nobody at the ttyd
	// (jgct#276; k8scc session-keep). true renders IM_SESSION_KEEP into
	// cluster-secrets, which jg-base's im reads as SESSION_KEEP. Absent or
	// false renders nothing. Separate from chamber_mode on purpose (ferry133
	// 2026-11-22, point 3). plugin.py refuses true on an im/disabled cluster.
	im_session_keep?: bool
	// The login credential for this cluster's im account, from fleet-ops'
	// `chamber-members mint`: rendered into Secret im-chamber (keys token,
	// url) in claudecode. Both or neither (plugin.py). No format constraint
	// on the token: cue vet echoes the value it rejects.
	chamber_token?: string & !=""
	chamber_url?:   string & !=""
	// The chamber-sign account's login credential, for jg-extras'
	// chamber/chamber-sign-notify (jg-extras#32; ferry133 2026-12-07):
	// rendered into Secret chamber-sign-notify (key token) in namespace
	// chamber. plugin.py requires chamber/chamber and
	// chamber/chamber-sign-notify in extras. No format constraint: cue vet
	// echoes the value it rejects.
	chamber_sign_token?: string & !=""
	// Registry pull credentials (jgct#272; first use jg-extras#23, the private
	// ghcr.io/ferry133/freepbx). Each entry renders one
	// kubernetes.io/dockerconfigjson Secret named `name` in every namespace
	// listed, which a workload names under imagePullSecrets. Absent = nothing
	// rendered. No format constraint on username or token: cue vet echoes the
	// value it rejects; plugin.py checks them and names only the entry.
	registry_pull_secrets?: [...#RegistryPullSecret]
	// factory provisioning credentials (extras/factory/factory in jg-base).
	// Only the cluster that hosts factory sets these -- jcom today. Every one is
	// optional and renders empty elsewhere, which is what the consuming Secret
	// expects: empty means "not issued yet", and each consumer fails loudly on
	// it (omnictl refuses to authenticate, gh reports no token, a zero-byte
	// deploy key fails at key load).
	//
	// Declared here 2026-08-27. Before that the consuming half existed in
	// jg-base while nothing could declare the values, so factory's pod ran
	// 2/2 Ready holding three empty credentials -- measured on jcom that day:
	// OMNI_SERVICE_ACCOUNT_KEY, GITHUB_TOKEN and CLOUDFLARE_API_TOKEN were all
	// len=0 while the pod, the Secret and the env names all read as present.
	//
	// Four, not five. `factory_cloudflare_token` was declared here on
	// 2026-08-27 and removed on 2026-08-29: ferry133/jg-base#44 established
	// that its premise was gone. That row assumed "the operator's Cloudflare
	// account holds every customer zone", and D11 (2026-08-25) puts each
	// customer's Cloudflare account under the customer's own identity —
	// measured, janncot.cc and jiahd.cc answer from different NS pairs, which
	// Cloudflare assigns per account. jg-base removed the consuming key in
	// #46, so a value set here would render into a Secret key that no longer
	// exists. Do not re-add it without reading that README section: the
	// deciding argument is that the credential cannot be singular while this
	// field is a scalar.
	factory_omni_sa_key?:            string & !=""
	factory_omni_endpoint?:          string & !=""
	// factory_omni_sa_key's expiry -- a date, not a fifth credential. Same
	// contract as talos_mcp_sa_key_expires above.
	factory_omni_sa_key_expires?:    =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
	factory_github_token?:           string & !=""
	// When that PAT expires. Same contract as the two above; jg-base's
	// daily-check row 25 reads it (ferry133/jg-base#99). GitHub shows the
	// expiry when the token is issued, and reports it in a response header.
	factory_github_token_expires?:   =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
	factory_fleet_ops_deploy_key?:   string & !=""
	postgres_password?: string & !=""
	trello_api_key?: string
	trello_api_token?: string
	trello_board_id?: string
	line_channel_access_token?: string
	line_channel_secret?: string
	line_notify_group_id?: string
	// Optional in general, REQUIRED when an extra that reads it is selected.
	// Conditional and not unconditional: a cluster that runs neither must not be
	// made to supply a key it does not use.
	//
	// Without this, selecting either extra rendered cleanly with an empty key
	// and the failure arrived later, from the workload, as an auth error a long
	// way from the field that caused it.
	//
	// ⚠️ What this does NOT check is provenance. Presence is all a schema can
	// see; whether the key belongs to the cluster's owner rather than to the
	// operator is a delivery-time question with a recorded answer, and a set,
	// valid, working key that bills the wrong party passes every check here.
	// Same shape as a notification address that delivers mail to the wrong
	// people.
	//
	// Also worth knowing: the two extras share this ONE variable rather than
	// holding a key each. Fine while one party owns both; a cluster that ever
	// runs them for different parties would be using one credential for both.
	anthropic_api_key?: string
	#AnthropicExtras: [
		"default/linebot",
		"default/synophoto",
	]
	if len([for e in extras if list.Contains(#AnthropicExtras, e) {e}]) > 0 {
		anthropic_api_key: string & !=""
	}
	database_url?: string
	// linebot-admin's Auth0 login and session cookie (ferry133/linebot#50,
	// jg-base#189). Required, not optional, when the cluster runs
	// default/linebot: before jgct#232 these existed only as hand-written
	// ciphertext in jg-jiahd, and every `task configure` deleted them
	// silently. A refusal here is the loud version of that deletion.
	linebot_auth0_domain?: string
	linebot_auth0_client_id?: string
	linebot_auth0_client_secret?: string
	linebot_admin_session_secret?: string
	if list.Contains(extras, "default/linebot") {
		linebot_auth0_domain: string & !=""
		linebot_auth0_client_id: string & !=""
		linebot_auth0_client_secret: string & !=""
		linebot_admin_session_secret: string & !=""
	}
	// jg-extras' rakazo/rakazo and hindsight/hindsight (jg-extras#34). The
	// owner's email and Hindsight's own Anthropic key come from here; the rest
	// is derived from age.key in plugin.py rakazo_config, and these optional
	// fields only PIN a derived value (before an age.key rotation). No format
	// constraint on the credential fields on purpose: cue vet prints the value
	// it rejects. plugin.py checks their shape (64 lowercase hex) without
	// echoing them, and refuses any of them set without its extra.
	rakazo_owner_email?: string & !=""
	rakazo_postgres_password?: string & !=""
	rakazo_app_db_password?: string & !=""
	rakazo_encryption_key?: string & !=""
	rakazo_better_auth_secret?: string & !=""
	rakazo_screen_proxy_secret?: string & !=""
	rakazo_owner_password?: string & !=""
	// Per bot computer, in millicores. Default 2000m (in jg-extras); a single
	// 4-CPU node needs 500m. The m is required: a bare "2" reaches the
	// ConfigMap as an integer after Flux substitution and is refused
	// (jg-extras#38, jgct#282).
	rakazo_sandbox_cpu_limit?: string & =~"^[1-9][0-9]*m$"
	// The public route behind an Auth0 gate (jg-extras#41). Off unless true.
	// The four below default to claudecode_auth0_* / claudecode_allowed_emails
	// and only pin a different tenant; plugin.py refuses a pin while the route
	// is off, and an on route with any of the four still empty. No format
	// constraint on the credential fields, as above.
	rakazo_external?: bool
	// false: the public route with no gate, Rakazo's own login only
	// (jg-extras#44; the mobile app cannot pass the gate). Default: gated.
	// plugin.py refuses it while rakazo_external is not true.
	rakazo_external_gate?: bool
	rakazo_auth0_domain?: string & !=""
	rakazo_auth0_client_id?: string & !=""
	rakazo_auth0_client_secret?: string & !=""
	rakazo_allowed_emails?: string & !=""
	hindsight_anthropic_api_key?: string & !=""
	hindsight_postgres_password?: string & !=""
	if list.Contains(extras, "rakazo/rakazo") {
		rakazo_owner_email: string & !=""
	}
	if list.Contains(extras, "hindsight/hindsight") {
		hindsight_anthropic_api_key: string & !=""
	}
	synophoto_auth0_domain?: string
	synophoto_auth0_client_id?: string
	synophoto_auth0_client_secret?: string
	synophoto_allowed_emails?: string
	synophoto_flask_secret_key?: string
	synophoto_nas_username?: string
	synophoto_nas_password?: string
	omni_gpg_key?: string
	mqtt_lb_ip?: net.IPv4 & !=""
	ingress_nginx_lb_ip?: net.IPv4 & !=""
	// LoadBalancer addresses for extras that used to hardcode one in jg-base.
	// Declared here so the narrowed pool knows about them — an address the pool
	// does not contain is an address the Service cannot get.
	mariadb_lb_ip?: net.IPv4 & !=""
	omni_udp_lb_ip?: net.IPv4 & !=""

	// Collapse every LAN-facing service onto one address. Their ports do not
	// overlap (80/443, 53, 1883), so one address serves all three, and finding
	// one free address on an unknown LAN is a far smaller problem than finding
	// three. When set it supersedes cluster_gateway_addr,
	// cluster_dns_gateway_addr and mqtt_lb_ip — those stay declared because the
	// cluster still has to state which addresses it claims, but all three
	// render to this one.
	//
	// Opt-in: collapsing moves services off addresses that LAN clients may
	// already be configured with.
	lan_shared_addr?: net.IPv4 & !=""

	// Deploy k8s-gateway, the in-cluster resolver for internal names. On by
	// default everywhere, because it is the only thing that answers them:
	// Cloudflare refuses to publish RFC1918 addresses, so there is no
	// public-DNS route. The operator points the router's DNS at it once during
	// installation. It shares its address with envoy-internal and mqtt, so it
	// costs nothing extra. Turn it off only where something else resolves those
	// names.
	k8s_gateway?: bool
	cloudflare_lan_tunnel_token?: string & !=""
	// monitoring/daily-check (base app on every cluster). Fields stay optional:
	// an unconfigured cluster's CronJob exits 0 with a "not configured" log
	// line instead of failing daily, so nothing breaks until these are set.
	daily_check_smtp_host?:             string
	daily_check_smtp_port?:             string
	daily_check_smtp_username?:         string
	daily_check_smtp_password?:         string
	daily_check_smtp_from?:             string
	daily_check_notify_email_to?:       string
	daily_check_healthchecks_ping_url?: string
	daily_check_endpoints?:             string

	// Standalone app repos (fleet-ops root `standalone-app-repos`, design
	// D1-D9; jgct#214 task 3.1). Each entry is one tenant: a private repo that
	// Flux reconciles into its own namespaces through its own ServiceAccount.
	// Defaulted rather than optional for the same reason as `extras`: the
	// checks below read it unconditionally. The default does not reach
	// makejinja (plugin.py reads cluster.yaml, not CUE's value), so absent and
	// `[]` must, and do, render the same — check-tenant-render.py asserts it.
	app_repos: *[] | [...#AppRepo]
	// The customer LAN's other subnets, routed back to from every tenant NAD
	// through node_default_gateway (jgct#240). No default here and none in
	// plugin.py: required once any tenant holds grants.l2, and `[]` is how to
	// say there is no other subnet. Overlap with node_cidr and with each other
	// is refused in plugin.py, which also has node_cidr's parsed form.
	lan_routed_cidrs?: [...net.IPCIDR]

	_app_repos_check: {
		name: list.UniqueItems() & [for r in app_repos {r.name}]
		// Two tenants in one namespace would share a RoleBinding target, so
		// either could act as the other. Across ALL entries, not per entry.
		namespaces: list.UniqueItems() & [for r in app_repos for n in r.namespaces {n}]
		// The agent's write key reaches `im` as ONE Secret
		// (`claudecode/im-apps-write-key`) and ONE `IM_APPS_REPO` value
		// (jg-base#183), so a second agent entry has nowhere to go: it would
		// render a second Secret of the same name and one of the two keys
		// would silently win.
		agents: list.MaxItems(1) & [for r in app_repos if r.kind == "agent" {r.name}]
		ha_apps: list.MaxItems(1) & [for r in app_repos if r.ha_app != _|_ {r.name}]
	}

	// A tenant is bound to `tenant-admin` in every namespace it declares, and
	// `tenant-admin` can read Secrets. So a tenant that declared `claudecode`
	// could read im's write key, `flux-system` every tenant's age key, and so
	// on. These are the namespaces the platform itself creates or deploys into,
	// enumerated from what is protected rather than from memory (2026-10-18:
	// every `kind: Namespace` name and every `namespace:`/`targetNamespace:`
	// value in jg-base main `6600713` and jgct main `791ec14`, plus the three
	// Kubernetes creates on its own). A namespace added to jg-base later is NOT
	// covered until it is added here. `home-assistant` added 2026-10-26 for the
	// jg-extras Home Assistant extra (jg-extras#13), before the extra moves in.
	// `chamber` added 2026-11-22 for the jg-extras Matrix server (jg-extras#27,
	// jgct#266), after it was already in jg-extras main. `hindsight`,
	// `rakazo`, `rakazo-sandboxes` added 2026-12-10 (jgct#282): jg-extras#35
	// brought them into jg-extras main and jgct#281 missed them, so this
	// guard went red on jgct main at 580bc1c.
	#ReservedNamespaces: [
		"cert-manager", "chamber", "claudecode", "db", "default", "factory",
		"flux-system", "freepbx", "hindsight", "home-assistant", "ingress-nginx",
		"kube-node-lease", "kube-public", "kube-system", "lan-address", "linebot",
		"longhorn-system", "monitoring", "mqtt", "network", "observability",
		"omni", "rakazo", "rakazo-sandboxes", "storage",
	]

	// RFC 1123 label: the name becomes a Namespace (default `[name]`) and the
	// suffix of `tenant-<name>` objects.
	#DNSLabel: =~"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"
	// The rejection names the namespace it refused (`out of bound
	// !="claudecode"`); namespace names are not credentials, so the echo
	// that keeps credential fields free of format constraints is harmless here.
	#TenantNamespace: #DNSLabel & and([for r in #ReservedNamespaces {!=r}])

	#AppRepo: {
		// Also a namespace name when `namespaces` is left out, so it is held
		// to the same reservation.
		name: #TenantNamespace
		// `owner/repo`, the same form as `repository_name`. Tenant repos are
		// company-held and private (spec: handover); visibility is not a field
		// because there is no second answer.
		repository: =~"^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$"
		//   agent   written by the cluster's own im (write deploy key, D5)
		//   vendor  written by a third party added as a collaborator
		kind: "agent" | "vendor"
		// The agent's name is fixed, not chosen: im's own instructions (k8scc
		// im-policy.md) reconcile `kustomization tenant-im-apps`, so an agent
		// by any other name renders fine and leaves im pointing at a
		// Kustomization that does not exist (root task 3.11).
		if kind == "agent" {
			name: "im-apps"
		}
		namespaces: *[name] | [...#TenantNamespace] & list.MinItems(1)
		branch?: string & !=""
		// The label of this tenant's Home Assistant app, when it runs one
		// (jgct#237): its public name is <ha_app>.<name>.<domain>, and the
		// base im reaches HA's MCP endpoint there once ha_im_token is set.
		// At most one tenant (the check below); plugin.py derives the URL.
		ha_app?: =~"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$"
		// Defaults (4 / 8Gi / 50, design D4) are applied in plugin.py — a CUE
		// default would never reach the template. Strings, because they go into
		// a ResourceQuota verbatim and `4` vs `"4"` changes nothing there while
		// an unquoted `8Gi` is a YAML string anyway.
		quota?: {
			cpu?:    string & !=""
			memory?: string & !=""
			pods?:   int & >0
		}
		// Every privilege is a grant from cluster.yaml; there is deliberately
		// no `pod_security` field. The PSA level is derived (D9):
		// host_network -> privileged, else baseline -> baseline, else
		// restricted. A level that could be written here is a level that could
		// disagree with the grants.
		grants?: #Grants
		// The tenant's own LoadBalancer pool, as one Cilium block. Required
		// when `grants.lan_ip` is above zero. Must lie outside `lb_pool_blocks`;
		// that is checked in plugin.py, because lb_pool_blocks is derived
		// there (overlapping pools report PoolConflict and the narrower one
		// silently never allocates — 2026-08-12).
		lan_ip_range?: {
			start: net.IPv4
			stop:  net.IPv4
		}
		if grants != _|_ if grants.lan_ip != _|_ if grants.lan_ip > 0 {
			lan_ip_range!: _
		}
		// The tenant's LAN addresses for `grants.l2` (jg-base#187): one
		// macvlan NAD per address on `interface`, the node NIC that carries
		// node_cidr (Talos: `talosctl get links`). It must exist under that
		// name on every node a tenant pod can land on. Range checks (inside
		// node_cidr, clear of the gateway, the nodes, every LoadBalancer pool
		// and the appliance probe's window) are in plugin.py.
		l2_network?: {
			interface: =~"^[A-Za-z0-9_.-]{1,15}$"
			start:     net.IPv4
			stop:      net.IPv4
		}
		if grants != _|_ if grants.l2 != _|_ if grants.l2 {
			l2_network!: _
		}
	}

	// All off by default. `devices` maps a device class to how many of it each
	// of the tenant's namespaces may request (jg-base#188). Which classes exist
	// is checked in plugin.py against what jg-base's device plugin advertises,
	// so the refusal can list them. `public` (jgct#250) lets the tenant's
	// HTTPRoutes attach to envoy-external; without it jg-base admits them on
	// envoy-internal only (jg-base#235).
	#Grants: {
		baseline?:     bool
		host_network?: bool
		lan_ip?:       int & >=0
		l2?:           bool
		devices?:      {[=~"^[a-z0-9-]+$"]: int & >0}
		public?:       bool
	}

	// One netdev_outside_probes target: `https://host[:port]/path` or
	// `host:port` (jg-base#222, the server's contract). No commas -- jg-base
	// receives the three joined by commas. A port is digits only: the server
	// parses it at import, and `https://host:abc/x` crashloops the sidecar
	// instead of leaving it reader-only (jgct#252).
	#NetdevProbe: =~"^(https://[^/:\\s,]+(:[0-9]{1,5})?/[^\\s,]*|[A-Za-z0-9.-]+:[0-9]{1,5})$"
}

#Config


// One registry pull credential (jgct#272). `registry` is the host a pull is
// addressed to (ghcr.io, registry.example:5000), with no scheme and no path.
#RegistryPullSecret: {
	name:     string & =~"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$"
	registry: string & =~"^[a-z0-9]([-a-z0-9.]*[a-z0-9])?(:[0-9]+)?$"
	username: string & !=""
	token:    string & !=""
	namespaces: [string & =~"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$", ...string & =~"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$"]
}
