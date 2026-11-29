package osprofile

import (
	"slices"
	"testing"
)

// suryMidSync is apt-get update (apt 2.4, Ubuntu 22.04) on packages.sury.org
// while its CDN synced, 2026-11-29 00:10 UTC: the Release file new, the
// index of another size.
const suryMidSync = `Hit:1 https://nginx.org/packages/ubuntu jammy InRelease
Get:2 https://packages.sury.org/php jammy InRelease [6,234 B]
Get:5 https://packages.sury.org/php jammy/main amd64 Packages [233 kB]
Err:5 https://packages.sury.org/php jammy/main amd64 Packages
  File has unexpected size (232868 != 232864). Mirror sync in progress? [IP: 2a04:4e42::820 443]
  Hashes of expected file:
   - Filesize:232864 [weak]
   - SHA256:9f1c0a0b4d3e2f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a
  Release file created at: Sun, 29 Nov 2026 00:08:46 +0000
Fetched 239 kB in 1s (312 kB/s)
Reading package lists...
E: Failed to fetch https://packages.sury.org/php/dists/jammy/main/binary-amd64/Packages.xz  File has unexpected size (232868 != 232864). Mirror sync in progress? [IP: 2a04:4e42::820 443]
   Hashes of expected file:
    - Filesize:232864 [weak]
    - SHA256:9f1c0a0b4d3e2f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a
   Release file created at: Sun, 29 Nov 2026 00:08:46 +0000
E: Some index files failed to download. They have been ignored, or old ones used instead.
`

// hashMismatch is apt-get update (apt 2.4) on an index of the size the
// Release file says and other hashes, as the testbed's mirror served it.
const hashMismatch = `Get:4 http://archive.ubuntu.com/ubuntu jammy-updates/main amd64 Packages [347 B]
Err:4 http://archive.ubuntu.com/ubuntu jammy-updates/main amd64 Packages
  Hash Sum mismatch
  Hashes of expected file:
   - Filesize:347 [weak]
   - SHA256:4b6dc2717bfae22af3fafac72ae53ea160b5b39cadbff937eabe690219afda32
  Hashes of received file:
   - SHA256:15f4a7c921c8dffa3de3fea1e4e803db702fe4b678ca4b2db007aa65460de159
   - Filesize:347 [weak]
  Last modification reported: Sun, 29 Nov 2026 00:48:42 +0000
  Release file created at: Sun, 29 Nov 2026 00:48:42 +0000
Reading package lists...
E: Failed to fetch http://archive.ubuntu.com/ubuntu/dists/jammy-updates/main/binary-amd64/by-hash/SHA256/4b6dc2717bfae22af3fafac72ae53ea160b5b39cadbff937eabe690219afda32  Hash Sum mismatch
   Hashes of expected file:
    - Filesize:347 [weak]
    - SHA256:4b6dc2717bfae22af3fafac72ae53ea160b5b39cadbff937eabe690219afda32
   Hashes of received file:
    - SHA256:15f4a7c921c8dffa3de3fea1e4e803db702fe4b678ca4b2db007aa65460de159
    - Filesize:347 [weak]
   Last modification reported: Sun, 29 Nov 2026 00:48:42 +0000
   Release file created at: Sun, 29 Nov 2026 00:48:42 +0000
E: Some index files failed to download. They have been ignored, or old ones used instead.
`

// An index update that failed only on index files that do not match the
// Release file apt had just fetched is a mirror caught in the middle of a
// sync, which a try minutes later finds whole; it names the repositories by
// their sources' URIs. Any other error among them lasts and is no such
// failure: a key apt lacks, a repository without a Release file (or a 404
// of an index, which a repository that is gone answers too), conflicting
// sources, the lists' lock, a package file an install could not fetch.
func TestAptIndexMidSync(t *testing.T) {
	apt := aptManager{}
	for _, c := range []struct {
		name, out string
		want      []string
	}{
		{"sury's CDN", suryMidSync, []string{"https://packages.sury.org/php"}},
		{"a hash mismatch", hashMismatch, []string{"http://archive.ubuntu.com/ubuntu"}},
		{"two repositories", suryMidSync + hashMismatch, []string{"https://packages.sury.org/php", "http://archive.ubuntu.com/ubuntu"}},
		{"an index apt checks in its lists", "E: Failed to fetch store:/var/lib/apt/lists/partial/deb.debian.org_debian_dists_trixie_main_binary-amd64_Packages.xz  Hash Sum mismatch\n" +
			"E: Some index files failed to download. They have been ignored, or old ones used instead.\n", []string{"deb.debian.org/debian"}},
		{"a flat repository", "E: Failed to fetch http://repo.example.com/flat/Packages.gz  File has unexpected size (10 != 12). Mirror sync in progress?\n", []string{"http://repo.example.com/flat"}},
		{"sury mid-sync, a key missing elsewhere", suryMidSync +
			"W: GPG error: https://repo.example.com/apt stable InRelease: The following signatures couldn't be verified because the public key is not available: NO_PUBKEY 4F4EA0AAE5267A6C\n" +
			"E: The repository 'https://repo.example.com/apt stable InRelease' is not signed.\n", nil},
		{"an index's 404", "E: Failed to fetch https://packages.sury.org/php/dists/jammy/main/binary-amd64/Packages  404  Not Found [IP: 2a04:4e42::820 443]\n" +
			"E: Some index files failed to download. They have been ignored, or old ones used instead.\n", nil},
		{"a repository that is gone", "Err:3 https://ppa.launchpadcontent.net/x/y/ubuntu jammy Release\n  404  Not Found [IP: 185.125.190.80 443]\n" +
			"E: The repository 'https://ppa.launchpadcontent.net/x/y/ubuntu jammy Release' does not have a Release file.\n", nil},
		{"conflicting sources", "E: Conflicting values set for option Signed-By regarding source https://packages.sury.org/php/ jammy: /etc/apt/keyrings/sury-php.gpg != \nE: The list of sources could not be read.\n", nil},
		{"the lists' lock", "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 9093 (apt-get)\nE: Unable to lock directory /var/lib/apt/lists/\n", nil},
		{"an install's package file", "E: Failed to fetch https://packages.sury.org/php/pool/main/p/php8.3/php8.3-fpm_8.3.14-1_amd64.deb  Hash Sum mismatch\n" +
			"E: Unable to fetch some archives, maybe run apt-get update or try with --fix-missing?\n", nil},
		{"no network: warnings only", "W: Failed to fetch https://packages.sury.org/php/dists/jammy/InRelease  Temporary failure resolving 'packages.sury.org'\n" +
			"W: Some index files failed to download. They have been ignored, or old ones used instead.\n", nil},
		{"nothing", "", nil},
	} {
		if got := apt.IndexMidSync(c.out); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// dnf -q -y --refresh makecache (dnf 4.14, Rocky 9) on a repository whose
// repomd.xml names a primary the mirror does not serve yet (404), or
// serves another one of (checksum) — dnf -q prints the same line for both,
// without its details —, and dnf without -q.
const (
	dnfPrimaryMissing = "Error: Failed to download metadata for repo 'remi-safe': Yum repo downloading error: Downloading error(s): repodata/0efd084faa180ccebc016d38583a77c023a68ee539b9b1f24e96c68717ad96a3-primary.xml.gz - Cannot download, all mirrors were already tried without success\n"
	dnfChecksumLoud   = `remi-safe                                       490 kB/s | 572  B     00:00
Errors during downloading metadata for repository 'remi-safe':
  - Downloading successful, but checksum doesn't match. Calculated: 43d2f7ee04abf2622454b10d222164b222a09649acc8b6e3e80c7841c8c04980(sha256)  Expected: 44f49f0498e0a91f9e10abec6aa4626113e66a01b534c830ee63211fca582d7e(sha256)
Error: Failed to download metadata for repo 'remi-safe': Yum repo downloading error: Downloading error(s): repodata/primary.xml.gz - Cannot download, all mirrors were already tried without success
`
)

// dnf's failure on files of repodata/ that repomd.xml names is a mirror
// caught mid-sync, named by the repository's id; one on repomd.xml itself —
// what no network, a name that does not resolve and a repository that is
// gone look like alike — or on a signature lasts, and so does any other
// error. none has no package manager to ask.
func TestDnfIndexMidSync(t *testing.T) {
	dnf := dnfManager{}
	for _, c := range []struct {
		name, out string
		want      []string
	}{
		{"a primary not there yet", dnfPrimaryMissing, []string{"remi-safe"}},
		{"another primary", dnfChecksumLoud, []string{"remi-safe"}},
		{"two files", "Error: Failed to download metadata for repo 'nginx-stable': Yum repo downloading error: Downloading error(s): repodata/a-primary.xml.gz - Cannot download, all mirrors were already tried without success; repodata/b-filelists.xml.gz - Cannot download, all mirrors were already tried without success\n", []string{"nginx-stable"}},
		{"repomd.xml", "Error: Failed to download metadata for repo 'remi-safe': Cannot download repomd.xml: Cannot download repodata/repomd.xml: All mirrors were tried\n", nil},
		{"repomd.xml among the files", "Error: Failed to download metadata for repo 'x': Yum repo downloading error: Downloading error(s): repodata/repomd.xml - Cannot download, all mirrors were already tried without success\n", nil},
		{"a signature", "Error: Failed to download metadata for repo 'percona': repomd.xml GPG signature verification error: Bad GPG signature\n", nil},
		{"a primary, then a match missing", dnfPrimaryMissing + "Error: Unable to find a match: php83-php-foo\n", nil},
		{"a package file", "Error: Error downloading packages:\n  Cannot download Packages/nginx-1.28.0-1.el9.ngx.x86_64.rpm: All mirrors were tried\n", nil},
		{"nothing", "", nil},
	} {
		if got := dnf.IndexMidSync(c.out); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if (noPackages{}).IndexMidSync(dnfPrimaryMissing) != nil || (aptManager{}).IndexMidSync(dnfPrimaryMissing) != nil || (dnfManager{}).IndexMidSync(suryMidSync) != nil {
		t.Error("one package manager's words taken for another's")
	}
}
