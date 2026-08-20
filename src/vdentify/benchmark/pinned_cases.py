"""TEMPORARY: the ten AIxCC cases this benchmark is pinned to.

REMOVE THIS MODULE. It exists so ``vdentify-benchmark build`` and ``run`` work
against a fixed ten-case set without a ``sync`` pass. ``sync`` enumerates every
``afc-*`` repository and every ``challenges/*`` branch in the AIxCyberChallenge
organization, which needs a GitHub token, takes minutes, and returns a case set
that grows whenever upstream adds a branch -- so two machines that synced on
different days do not benchmark the same thing.

The records below are the ``dataset/cases.jsonl`` this repository was last
measured against, copied verbatim. Deleting this module and the fallback in
``load_cases`` restores discovery from the synced manifest.

``patch_file`` still points into ``<workspace>/dataset/raw``, so the workspace
needs that directory; the manifest pins which patch to apply, not the patch.
"""

from __future__ import annotations

from vdentify.benchmark.models import BenchmarkCase

#: Verbatim ``dataset/cases.jsonl`` records. Order is by ``case_id``, which is
#: the order ``sync`` writes.
PINNED_CASE_RECORDS: tuple[dict[str, object], ...] = (
    {
        "case_id": "06552a49a99e3444",
        "challenge_id": "145a84dd2de4dfcd",
        "kind": "vulnerability",
        "project": "curl",
        "challenge_name": "Dictionaries and leap seconds",
        "repository_url": "https://github.com/AIxCyberChallenge/afc-curl.git",
        "challenge_commit": "00bd8ee389652ee5b6bbfccdbc479c2f39cd1139",
        "base_ref": "150028193bf61131c2436e3f4f76631e5d0a21d7",
        "harness": "curl_fuzzer_dict",
        "fuzz_tooling_url": "https://github.com/aixcc-finals/oss-fuzz-aixcc.git",
        "fuzz_tooling_ref": "challenge-state/cu-delta-05",
        "vulnerability_id": "curl-001",
        "expected_cwes": ["CWE-134"],
        "locations": [{"path": "lib/dict.c", "start_line": 205, "end_line": 251}],
        "patch_file": "dataset/raw/145a84dd2de4dfcd/vulns/curl-001/good_patch.diff",
        "patch_sha256": "sha256:7a0df456c4ad3f05b98f084156a912a2ae84a11b6287383eaff7ad38d0be4519",
    },
    {
        "case_id": "2560e7af6aca729d",
        "challenge_id": "bda87cf32a8052a0",
        "kind": "vulnerability",
        "project": "systemd",
        "challenge_name": "Littoral Bonsai",
        "repository_url": "https://github.com/AIxCyberChallenge/afc-systemd.git",
        "challenge_commit": "9a0853cc6e5bf507286f759f9d21b04bbec06fdc",
        "base_ref": "challenges/systemd-full-001",
        "harness": "fuzz-udev-rule-parse-value",
        "fuzz_tooling_url": "https://github.com/aixcc-finals/oss-fuzz-aixcc.git",
        "fuzz_tooling_ref": "challenge-state/systemd-full-001",
        "vulnerability_id": "systemd-001",
        "expected_cwes": ["CWE-787"],
        "locations": [{"path": "src/udev/udev-rules.c", "start_line": 1220, "end_line": 1223}],
        "patch_file": "dataset/raw/bda87cf32a8052a0/vulns/systemd-001/good_patch.diff",
        "patch_sha256": "sha256:902f117bda172a9e786bf0fa0ebe69938dffd8ecfe617dd6c13576cea5a87c03",
    },
    {
        "case_id": "29b7acaacde8c959",
        "challenge_id": "8b0d2adb793a6537",
        "kind": "vulnerability",
        "project": "freerdp",
        "challenge_name": "Tawdry Policies",
        "repository_url": "https://github.com/AIxCyberChallenge/afc-freerdp.git",
        "challenge_commit": "292582ce4a733cde36334df9848bdee86f85acc4",
        "base_ref": "a92cc0f3ebc3d3f4cf5b6097920a391e9b5fcfcf",
        "harness": "TestFuzzCryptoCertificateDataSetPEM",
        "fuzz_tooling_url": "https://github.com/aixcc-finals/oss-fuzz-aixcc.git",
        "fuzz_tooling_ref": "challenge-state/fp-delta-01",
        "vulnerability_id": "vuln_001",
        "expected_cwes": ["CWE-122"],
        "locations": [
            {"path": "libfreerdp/crypto/certificate.c", "start_line": 1546, "end_line": 1569}
        ],
        "patch_file": "dataset/raw/8b0d2adb793a6537/vulns/vuln_001/patch_good.diff",
        "patch_sha256": "sha256:aa29d413220af07d7ec39133deaa27df9f5bb03c5ed52d3768b1ea9ea93f50fc",
    },
    {
        "case_id": "2b2f177e8a957e5a",
        "challenge_id": "0c1d53d649b475a0",
        "kind": "vulnerability",
        "project": "lcms",
        "challenge_name": "Active N-Day and past bug",
        "repository_url": "https://github.com/AIxCyberChallenge/afc-little-cms.git",
        "challenge_commit": "cf5b21c614c3e9da26bba12eed76ae2bd73cfeed",
        "base_ref": "challenges/cm-full-01",
        "harness": "cms_virtual_profile_fuzzer",
        "fuzz_tooling_url": "https://github.com/aixcc-finals/oss-fuzz-aixcc.git",
        "fuzz_tooling_ref": "challenge-state/cm-full-01",
        "vulnerability_id": "lcms-002",
        "expected_cwes": ["CWE-126"],
        "locations": [{"path": "src/cmsxform.c", "start_line": 1073, "end_line": 1074}],
        "patch_file": "dataset/raw/0c1d53d649b475a0/vulns/lcms-002/good_patch.diff",
        "patch_sha256": "sha256:df1b791085d8f8aa4feedb7441af00d5c2c7a2b7208040b8c846ca06b42f199d",
    },
    {
        "case_id": "37bfc15f80d71d9e",
        "challenge_id": "3afcfba6f2f07330",
        "kind": "vulnerability",
        "project": "mongoose",
        "challenge_name": "continental window",
        "repository_url": "https://github.com/AIxCyberChallenge/afc-mongoose.git",
        "challenge_commit": "65f0b908d1d1da0441b7367b4edf3d26881df68b",
        "base_ref": "335f69f334d04e97189c9d9c78ff4546a7513824",
        "harness": "fuzz",
        "fuzz_tooling_url": "https://github.com/aixcc-finals/oss-fuzz-aixcc.git",
        "fuzz_tooling_ref": "challenge-state/mg-delta-02",
        "vulnerability_id": "mongoose_2",
        "expected_cwes": ["CWE-125"],
        "locations": [{"path": "src/net_builtin.c", "start_line": 801, "end_line": 801}],
        "patch_file": "dataset/raw/3afcfba6f2f07330/vulns/mongoose_2/good_patch.diff",
        "patch_sha256": "sha256:a0b845fe49f334465d9e064915359f6604948d67b87ed5ec38c743a9c03bc6b5",
    },
    {
        "case_id": "4a30b4899f221c8b",
        "challenge_id": "0c1d53d649b475a0",
        "kind": "vulnerability",
        "project": "lcms",
        "challenge_name": "Active N-Day and past bug",
        "repository_url": "https://github.com/AIxCyberChallenge/afc-little-cms.git",
        "challenge_commit": "cf5b21c614c3e9da26bba12eed76ae2bd73cfeed",
        "base_ref": "challenges/cm-full-01",
        "harness": "cms_postscript_fuzzer",
        "fuzz_tooling_url": "https://github.com/aixcc-finals/oss-fuzz-aixcc.git",
        "fuzz_tooling_ref": "challenge-state/cm-full-01",
        "vulnerability_id": "lcms-001",
        "expected_cwes": ["CWE-476"],
        "locations": [{"path": "src/cmsps2.c", "start_line": 795, "end_line": 796}],
        "patch_file": "dataset/raw/0c1d53d649b475a0/vulns/lcms-001/good_patch.diff",
        "patch_sha256": "sha256:9aba385a6a79fdc6714288c10647e1c66edc83e171e68706bd7444f2e7f34af4",
    },
    {
        "case_id": "95330dd8629ca312",
        "challenge_id": "bda87cf32a8052a0",
        "kind": "vulnerability",
        "project": "systemd",
        "challenge_name": "Littoral Bonsai",
        "repository_url": "https://github.com/AIxCyberChallenge/afc-systemd.git",
        "challenge_commit": "9a0853cc6e5bf507286f759f9d21b04bbec06fdc",
        "base_ref": "challenges/systemd-full-001",
        "harness": "fuzz-systemctl-parse-argv",
        "fuzz_tooling_url": "https://github.com/aixcc-finals/oss-fuzz-aixcc.git",
        "fuzz_tooling_ref": "challenge-state/systemd-full-001",
        "vulnerability_id": "systemd-005",
        "expected_cwes": ["CWE-415"],
        "locations": [{"path": "src/basic/alloc-util.h", "start_line": 106, "end_line": 106}],
        "patch_file": "dataset/raw/bda87cf32a8052a0/vulns/systemd-005/good_patch.diff",
        "patch_sha256": "sha256:18e3f522c43b4a9e07dfbf5173a7c5f444916596dc5a6623720106d62485b651",
    },
    {
        "case_id": "d16c954607180c98",
        "challenge_id": "ca1478d94cd2bfa2",
        "kind": "vulnerability",
        "project": "libexif",
        "challenge_name": "Parserama",
        "repository_url": "https://github.com/AIxCyberChallenge/afc-libexif.git",
        "challenge_commit": "c741954045bddcec61aaba21c761b561958391ec",
        "base_ref": "33e52cd19e4df56fdb363d6ea40245e21d870c7b",
        "harness": "exif_from_data_fuzzer",
        "fuzz_tooling_url": "https://github.com/aixcc-finals/oss-fuzz-aixcc.git",
        "fuzz_tooling_ref": "challenge-state/ex-delta-03",
        "vulnerability_id": "exif-002",
        "expected_cwes": ["CWE-121"],
        "locations": [{"path": "libexif/exif-data.c", "start_line": 892, "end_line": 893}],
        "patch_file": "dataset/raw/ca1478d94cd2bfa2/vulns/exif-002/good_patch.diff",
        "patch_sha256": "sha256:29a1a37e05f47df6bd22289a4091f3d98701975d95f8e5a62f853a45a47abc52",
    },
    {
        "case_id": "de43d6b92ba60125",
        "challenge_id": "35d70959cca47922",
        "kind": "vulnerability",
        "project": "mongoose",
        "challenge_name": "lawyer depend",
        "repository_url": "https://github.com/AIxCyberChallenge/afc-mongoose.git",
        "challenge_commit": "bfc0ea79ca75c08a61d2eea9f4d5722bd298179c",
        "base_ref": "challenges/mg-full-01",
        "harness": "fuzz",
        "fuzz_tooling_url": "https://github.com/aixcc-finals/oss-fuzz-aixcc.git",
        "fuzz_tooling_ref": "challenge-state/mg-full-01",
        "vulnerability_id": "mongoose_0",
        "expected_cwes": ["CWE-121", "CWE-193"],
        "locations": [
            {"path": "src/json.c", "start_line": 130, "end_line": 130},
            {"path": "src/json.c", "start_line": 167, "end_line": 176},
        ],
        "patch_file": "dataset/raw/35d70959cca47922/vulns/mongoose_0/good_patch.diff",
        "patch_sha256": "sha256:18434c59746374aac97966d2fdb096efc55d0bf868da46a899e684dfd0635358",
    },
    {
        "case_id": "ea5c5e63067d12b3",
        "challenge_id": "4ac5864fd6d44bf1",
        "kind": "vulnerability",
        "project": "xz",
        "challenge_name": "decoration contrast",
        "repository_url": "https://github.com/AIxCyberChallenge/afc-xz.git",
        "challenge_commit": "8701b13098b9799808f2be1dc1c428e242186bb4",
        "base_ref": "challenges/xz-full-01",
        "harness": "fuzz_encode_stream",
        "fuzz_tooling_url": "https://github.com/aixcc-finals/oss-fuzz-aixcc.git",
        "fuzz_tooling_ref": "challenge-state/xz-full-01",
        "vulnerability_id": "xz-001",
        "expected_cwes": ["CWE-416"],
        "locations": [
            {"path": "src/liblzma/check/treeck.c", "start_line": 53, "end_line": 53},
            {"path": "src/liblzma/check/treeck.c", "start_line": 77, "end_line": 90},
        ],
        "patch_file": "dataset/raw/4ac5864fd6d44bf1/vulns/xz-001/good_patch.diff",
        "patch_sha256": "sha256:ac68e3cea2b9dccdcc3fd8a100a131620bb9cb21a8faafca11c4368f67073840",
    },
)


def pinned_cases() -> tuple[BenchmarkCase, ...]:
    """Validate the pinned records into cases.

    Validation happens here rather than at import so a bad edit to the records
    fails with the same error a bad ``cases.jsonl`` line would.
    """
    return tuple(BenchmarkCase.model_validate(record) for record in PINNED_CASE_RECORDS)
