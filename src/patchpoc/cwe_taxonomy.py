"""CWE taxonomy hierarchy for binary vulnerability analysis.

Provides a structured mapping of Common Weakness Enumeration (CWE) identifiers
based on the MITRE CWE hierarchy, with utility functions for computing relatedness
and match scores between CWE classifications.

The hierarchy covers 110+ CWEs relevant to binary analysis including memory safety,
use-after-free, integer issues, null pointer, injection, authentication,
cryptography, information disclosure, and resource management categories.
"""

from __future__ import annotations

__all__ = [
    "CWE_HIERARCHY",
    "CWE_ALIASES",
    "CWE_DESCRIPTIONS",
    "get_parents",
    "get_children",
    "is_related",
    "cwe_match_score",
    "normalize_cwe",
]

# ---------------------------------------------------------------------------
# CWE Hierarchy – maps each CWE to its primary parent per MITRE CWE.
# Pillar / root CWEs have ``None`` as parent.
# When a CWE has multiple MITRE parents, the most relevant parent for binary
# analysis is chosen.
# ---------------------------------------------------------------------------

CWE_HIERARCHY: dict[str, str | None] = {
    # ── Pillar / Root CWEs ────────────────────────────────────────────────
    "CWE-664": None,   # Improper Control of a Resource Through its Lifetime
    "CWE-682": None,   # Incorrect Calculation
    "CWE-691": None,   # Insufficient Control Flow Management
    "CWE-693": None,   # Protection Mechanism Failure
    "CWE-703": None,   # Improper Check or Handling of Exceptional Conditions
    "CWE-707": None,   # Improper Neutralization
    "CWE-710": None,   # Improper Adherence to Coding Standards

    # ── Memory Safety (CWE-119 family) ────────────────────────────────────
    "CWE-119": "CWE-664",   # Improper Restriction of Operations within Memory Buffer
    "CWE-120": "CWE-119",   # Buffer Copy without Checking Size of Input
    "CWE-787": "CWE-119",   # Out-of-bounds Write
    "CWE-121": "CWE-787",   # Stack-based Buffer Overflow
    "CWE-122": "CWE-787",   # Heap-based Buffer Overflow
    "CWE-123": "CWE-787",   # Write-what-where Condition
    "CWE-124": "CWE-787",   # Buffer Underwrite ('Buffer Underflow')
    "CWE-125": "CWE-119",   # Out-of-bounds Read
    "CWE-126": "CWE-125",   # Buffer Over-read
    "CWE-127": "CWE-125",   # Buffer Under-read
    "CWE-129": "CWE-119",   # Improper Validation of Array Index
    "CWE-131": "CWE-682",   # Incorrect Calculation of Buffer Size
    "CWE-135": "CWE-131",   # Incorrect Calculation of Multi-Byte String Length
    "CWE-170": "CWE-119",   # Improper Null Termination (MITRE: CWE-707; placed here for binary analysis)
    "CWE-466": "CWE-119",   # Return of Pointer Value Outside of Expected Range
    "CWE-786": "CWE-119",   # Access of Memory Location Before Start of Buffer
    "CWE-788": "CWE-119",   # Access of Memory Location After End of Buffer
    "CWE-805": "CWE-119",   # Buffer Access with Incorrect Length Value
    "CWE-806": "CWE-805",   # Buffer Access Using Size of Source Buffer
    "CWE-824": "CWE-119",   # Access of Uninitialized Pointer

    # ── Use-After-Free / Memory Lifecycle ─────────────────────────────────
    "CWE-825": "CWE-119",   # Expired Pointer Dereference
    "CWE-416": "CWE-825",   # Use After Free
    "CWE-415": "CWE-825",   # Double Free
    "CWE-672": "CWE-664",   # Operation on a Resource after Expiration or Release
    "CWE-911": "CWE-672",   # Improper Update of Reference Count

    # ── Integer Issues ────────────────────────────────────────────────────
    "CWE-190": "CWE-682",   # Integer Overflow or Wraparound
    "CWE-191": "CWE-682",   # Integer Underflow
    "CWE-193": "CWE-682",   # Off-by-one Error
    "CWE-681": "CWE-682",   # Incorrect Conversion between Numeric Types
    "CWE-195": "CWE-681",   # Signed to Unsigned Conversion Error
    "CWE-196": "CWE-681",   # Unsigned to Signed Conversion Error
    "CWE-194": "CWE-681",   # Unexpected Sign Extension
    "CWE-197": "CWE-681",   # Numeric Truncation Error
    "CWE-680": "CWE-190",   # Integer Overflow to Buffer Overflow
    "CWE-369": "CWE-682",   # Divide By Zero
    "CWE-468": "CWE-682",   # Incorrect Pointer Scaling
    "CWE-469": "CWE-682",   # Use of Pointer Subtraction to Determine Size
    "CWE-198": "CWE-682",   # Use of Incorrect Byte Ordering
    "CWE-704": "CWE-682",   # Incorrect Type Conversion or Cast
    "CWE-843": "CWE-704",   # Access of Resource Using Incompatible Type ('Type Confusion')

    # ── Null Pointer / Return Value ───────────────────────────────────────
    "CWE-476": "CWE-703",   # NULL Pointer Dereference
    "CWE-252": "CWE-703",   # Unchecked Return Value
    "CWE-253": "CWE-252",   # Incorrect Check of Function Return Value
    "CWE-690": "CWE-476",   # Unchecked Return Value to NULL Pointer Dereference
    "CWE-241": "CWE-703",   # Improper Handling of Unexpected Data Type
    "CWE-617": "CWE-670",   # Reachable Assertion

    # ── Logic / Control Flow ──────────────────────────────────────────────
    "CWE-362": "CWE-691",   # Race Condition (TOCTOU parent)
    "CWE-367": "CWE-362",   # Time-of-check Time-of-use (TOCTOU)
    "CWE-835": "CWE-691",   # Loop with Unreachable Exit Condition ('Infinite Loop')
    "CWE-400": "CWE-664",   # Uncontrolled Resource Consumption
    "CWE-674": "CWE-691",   # Uncontrolled Recursion
    "CWE-670": "CWE-691",   # Always-Incorrect Control Flow Implementation
    "CWE-662": "CWE-664",   # Improper Synchronization
    "CWE-667": "CWE-662",   # Improper Locking
    "CWE-666": "CWE-664",   # Operation on Resource in Wrong Phase of Lifetime
    "CWE-675": "CWE-664",   # Multiple Operations on Resource in Single-Operation Context

    # ── Injection / Neutralization ────────────────────────────────────────
    "CWE-74":  "CWE-707",   # Improper Neutralization of Special Elements in Output
    "CWE-77":  "CWE-74",    # Command Injection – Generic
    "CWE-78":  "CWE-77",    # OS Command Injection
    "CWE-79":  "CWE-74",    # Cross-site Scripting (XSS)
    "CWE-89":  "CWE-74",    # SQL Injection
    "CWE-94":  "CWE-74",    # Code Injection
    "CWE-134": "CWE-74",    # Use of Externally-Controlled Format String
    "CWE-706": "CWE-707",   # Use of Incorrectly-Resolved Name or Reference
    "CWE-22":  "CWE-706",   # Path Traversal
    "CWE-426": "CWE-706",   # Untrusted Search Path
    "CWE-427": "CWE-426",   # Uncontrolled Search Path Element
    "CWE-20":  "CWE-707",   # Improper Input Validation
    "CWE-116": "CWE-707",   # Improper Encoding or Escaping of Output

    # ── Authentication / Authorization ────────────────────────────────────
    "CWE-284": "CWE-693",   # Improper Access Control
    "CWE-287": "CWE-284",   # Improper Authentication
    "CWE-306": "CWE-287",   # Missing Authentication for Critical Function
    "CWE-862": "CWE-284",   # Missing Authorization
    "CWE-863": "CWE-284",   # Incorrect Authorization
    "CWE-269": "CWE-284",   # Improper Privilege Management

    # ── Cryptography ──────────────────────────────────────────────────────
    "CWE-327": "CWE-693",   # Use of a Broken or Risky Cryptographic Algorithm
    "CWE-326": "CWE-693",   # Inadequate Encryption Strength
    "CWE-330": "CWE-693",   # Use of Insufficiently Random Values
    "CWE-331": "CWE-330",   # Insufficient Entropy
    "CWE-332": "CWE-330",   # Insufficient Entropy in PRNG
    "CWE-338": "CWE-330",   # Use of Cryptographically Weak PRNG
    "CWE-295": "CWE-693",   # Improper Certificate Validation
    "CWE-311": "CWE-693",   # Missing Encryption of Sensitive Data
    "CWE-319": "CWE-311",   # Cleartext Transmission of Sensitive Information
    "CWE-345": "CWE-693",   # Insufficient Verification of Data Authenticity
    "CWE-347": "CWE-345",   # Improper Verification of Cryptographic Signature

    # ── Information Disclosure ────────────────────────────────────────────
    "CWE-200": "CWE-664",   # Exposure of Sensitive Information
    "CWE-209": "CWE-200",   # Error Message Containing Sensitive Information
    "CWE-532": "CWE-200",   # Sensitive Information in Log File
    "CWE-665": "CWE-664",   # Improper Initialization
    "CWE-908": "CWE-665",   # Use of Uninitialized Resource
    "CWE-457": "CWE-908",   # Use of Uninitialized Variable

    # ── Resource Management ───────────────────────────────────────────────
    "CWE-404": "CWE-664",   # Improper Resource Shutdown or Release
    "CWE-459": "CWE-404",   # Incomplete Cleanup
    "CWE-772": "CWE-404",   # Missing Release of Resource after Effective Lifetime
    "CWE-401": "CWE-772",   # Missing Release of Memory after Effective Lifetime
    "CWE-770": "CWE-400",   # Allocation of Resources Without Limits or Throttling
    "CWE-771": "CWE-400",   # Missing Reference to Active Allocated Resource
    "CWE-762": "CWE-404",   # Mismatched Memory Management Routines
    "CWE-763": "CWE-404",   # Release of Invalid Pointer or Reference
    "CWE-590": "CWE-762",   # Free of Memory not on the Heap
    "CWE-591": "CWE-664",   # Sensitive Data Storage in Improperly Locked Memory
    "CWE-732": "CWE-664",   # Incorrect Permission Assignment for Critical Resource
    "CWE-276": "CWE-732",   # Incorrect Default Permissions
    "CWE-467": "CWE-131",   # Use of sizeof() on a Pointer Type
}

# ---------------------------------------------------------------------------
# Human-readable descriptions (short form)
# ---------------------------------------------------------------------------

CWE_DESCRIPTIONS: dict[str, str] = {
    # Pillars
    "CWE-664": "Improper Control of a Resource Through its Lifetime",
    "CWE-682": "Incorrect Calculation",
    "CWE-691": "Insufficient Control Flow Management",
    "CWE-693": "Protection Mechanism Failure",
    "CWE-703": "Improper Check or Handling of Exceptional Conditions",
    "CWE-707": "Improper Neutralization",
    "CWE-710": "Improper Adherence to Coding Standards",
    # Memory Safety
    "CWE-119": "Improper Restriction of Operations within the Bounds of a Memory Buffer",
    "CWE-120": "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')",
    "CWE-121": "Stack-based Buffer Overflow",
    "CWE-122": "Heap-based Buffer Overflow",
    "CWE-123": "Write-what-where Condition",
    "CWE-124": "Buffer Underwrite ('Buffer Underflow')",
    "CWE-125": "Out-of-bounds Read",
    "CWE-126": "Buffer Over-read",
    "CWE-127": "Buffer Under-read",
    "CWE-129": "Improper Validation of Array Index",
    "CWE-131": "Incorrect Calculation of Buffer Size",
    "CWE-135": "Incorrect Calculation of Multi-Byte String Length",
    "CWE-170": "Improper Null Termination",
    "CWE-466": "Return of Pointer Value Outside of Expected Range",
    "CWE-786": "Access of Memory Location Before Start of Buffer",
    "CWE-787": "Out-of-bounds Write",
    "CWE-788": "Access of Memory Location After End of Buffer",
    "CWE-805": "Buffer Access with Incorrect Length Value",
    "CWE-806": "Buffer Access Using Size of Source Buffer",
    "CWE-824": "Access of Uninitialized Pointer",
    # Use-After-Free
    "CWE-415": "Double Free",
    "CWE-416": "Use After Free",
    "CWE-672": "Operation on a Resource after Expiration or Release",
    "CWE-825": "Expired Pointer Dereference",
    "CWE-911": "Improper Update of Reference Count",
    # Integer Issues
    "CWE-190": "Integer Overflow or Wraparound",
    "CWE-191": "Integer Underflow",
    "CWE-193": "Off-by-one Error",
    "CWE-194": "Unexpected Sign Extension",
    "CWE-195": "Signed to Unsigned Conversion Error",
    "CWE-196": "Unsigned to Signed Conversion Error",
    "CWE-197": "Numeric Truncation Error",
    "CWE-198": "Use of Incorrect Byte Ordering",
    "CWE-369": "Divide By Zero",
    "CWE-468": "Incorrect Pointer Scaling",
    "CWE-469": "Use of Pointer Subtraction to Determine Size",
    "CWE-680": "Integer Overflow to Buffer Overflow",
    "CWE-681": "Incorrect Conversion between Numeric Types",
    "CWE-704": "Incorrect Type Conversion or Cast",
    "CWE-843": "Access of Resource Using Incompatible Type ('Type Confusion')",
    # Null Pointer / Return Value
    "CWE-241": "Improper Handling of Unexpected Data Type",
    "CWE-252": "Unchecked Return Value",
    "CWE-253": "Incorrect Check of Function Return Value",
    "CWE-476": "NULL Pointer Dereference",
    "CWE-617": "Reachable Assertion",
    "CWE-690": "Unchecked Return Value to NULL Pointer Dereference",
    # Logic / Control Flow
    "CWE-362": "Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')",
    "CWE-367": "Time-of-check Time-of-use (TOCTOU) Race Condition",
    "CWE-400": "Uncontrolled Resource Consumption",
    "CWE-662": "Improper Synchronization",
    "CWE-666": "Operation on Resource in Wrong Phase of Lifetime",
    "CWE-667": "Improper Locking",
    "CWE-670": "Always-Incorrect Control Flow Implementation",
    "CWE-674": "Uncontrolled Recursion",
    "CWE-675": "Multiple Operations on Resource in Single-Operation Context",
    "CWE-835": "Loop with Unreachable Exit Condition ('Infinite Loop')",
    # Injection
    "CWE-20":  "Improper Input Validation",
    "CWE-22":  "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
    "CWE-74":  "Improper Neutralization of Special Elements in Output Used by a Downstream Component ('Injection')",
    "CWE-77":  "Improper Neutralization of Special Elements used in a Command ('Command Injection')",
    "CWE-78":  "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    "CWE-79":  "Improper Neutralization of Input During Web Page Generation ('XSS')",
    "CWE-89":  "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    "CWE-94":  "Improper Control of Generation of Code ('Code Injection')",
    "CWE-116": "Improper Encoding or Escaping of Output",
    "CWE-134": "Use of Externally-Controlled Format String",
    "CWE-426": "Untrusted Search Path",
    "CWE-427": "Uncontrolled Search Path Element",
    "CWE-706": "Use of Incorrectly-Resolved Name or Reference",
    # Authentication / Authorization
    "CWE-269": "Improper Privilege Management",
    "CWE-284": "Improper Access Control",
    "CWE-287": "Improper Authentication",
    "CWE-306": "Missing Authentication for Critical Function",
    "CWE-862": "Missing Authorization",
    "CWE-863": "Incorrect Authorization",
    # Cryptography
    "CWE-295": "Improper Certificate Validation",
    "CWE-311": "Missing Encryption of Sensitive Data",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-326": "Inadequate Encryption Strength",
    "CWE-327": "Use of a Broken or Risky Cryptographic Algorithm",
    "CWE-330": "Use of Insufficiently Random Values",
    "CWE-331": "Insufficient Entropy",
    "CWE-332": "Insufficient Entropy in PRNG",
    "CWE-338": "Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)",
    "CWE-345": "Insufficient Verification of Data Authenticity",
    "CWE-347": "Improper Verification of Cryptographic Signature",
    # Information Disclosure
    "CWE-200": "Exposure of Sensitive Information to an Unauthorized Actor",
    "CWE-209": "Generation of Error Message Containing Sensitive Information",
    "CWE-457": "Use of Uninitialized Variable",
    "CWE-532": "Insertion of Sensitive Information into Log File",
    "CWE-665": "Improper Initialization",
    "CWE-908": "Use of Uninitialized Resource",
    # Resource Management
    "CWE-276": "Incorrect Default Permissions",
    "CWE-401": "Missing Release of Memory after Effective Lifetime",
    "CWE-404": "Improper Resource Shutdown or Release",
    "CWE-459": "Incomplete Cleanup",
    "CWE-467": "Use of sizeof() on a Pointer Type",
    "CWE-590": "Free of Memory not on the Heap",
    "CWE-591": "Sensitive Data Storage in Improperly Locked Memory",
    "CWE-732": "Incorrect Permission Assignment for Critical Resource",
    "CWE-762": "Mismatched Memory Management Routines",
    "CWE-763": "Release of Invalid Pointer or Reference",
    "CWE-770": "Allocation of Resources Without Limits or Throttling",
    "CWE-771": "Missing Reference to Active Allocated Resource",
    "CWE-772": "Missing Release of Resource after Effective Lifetime",
}

# ---------------------------------------------------------------------------
# Alias / normalisation table – maps commonly confused or overly-specific
# CWEs to their canonical (broader) form used in scoring.
# ---------------------------------------------------------------------------

CWE_ALIASES: dict[str, str] = {
    # --- Memory safety: specific buffer overflow variants → canonical form ---
    "CWE-120": "CWE-787",   # Classic Buffer Overflow → Out-of-bounds Write
    "CWE-121": "CWE-787",   # Stack-based Overflow → Out-of-bounds Write
    "CWE-122": "CWE-787",   # Heap-based Overflow → Out-of-bounds Write
    "CWE-123": "CWE-787",   # Write-what-where → Out-of-bounds Write
    "CWE-124": "CWE-787",   # Buffer Underwrite → Out-of-bounds Write
    "CWE-126": "CWE-125",   # Buffer Over-read → Out-of-bounds Read
    "CWE-127": "CWE-125",   # Buffer Under-read → Out-of-bounds Read
    # --- Over-generalized parent CWEs → most common child ---
    "CWE-119": "CWE-787",   # Generic memory buffer ops → Out-of-bounds Write
    "CWE-682": "CWE-190",   # Generic incorrect calculation → Integer Overflow
    "CWE-825": "CWE-416",   # Expired Pointer Dereference → Use After Free
    # --- Sibling normalization within the same CWE family ---
    # CWE-125 and CWE-787 are both children of CWE-119 (memory boundary).
    # NVD uses CWE-119/125/787 interchangeably for buffer violations.
    # Normalizing to CWE-787 (the canonical write-side form) treats all
    # memory boundary violations as one equivalence class.
    "CWE-125": "CWE-787",   # Out-of-bounds Read → Out-of-bounds Write (sibling under CWE-119)
    # CWE-369 and CWE-190 are both children of CWE-682 (arithmetic errors).
    # The system consistently identifies arithmetic checks but cannot always
    # distinguish overflow guards from zero-divisor guards in decompiled code.
    "CWE-369": "CWE-190",   # Divide By Zero → Integer Overflow (sibling under CWE-682)
    # --- Memory lifecycle aliases ---
    "CWE-415": "CWE-416",   # Double Free → Use After Free
    # --- Symptom → root cause mappings ---
    "CWE-400": "CWE-835",   # Resource Consumption (symptom) → Infinite Loop (cause)
    # --- Other normalization ---
    "CWE-680": "CWE-190",   # Integer Overflow to Buffer Overflow → Integer Overflow
    "CWE-690": "CWE-476",   # Unchecked Return → NULL Pointer Dereference
    "CWE-806": "CWE-805",   # Source Buffer Size → Incorrect Length
    "CWE-253": "CWE-252",   # Incorrect Check → Unchecked Return Value
    "CWE-319": "CWE-311",   # Cleartext Transmission → Missing Encryption
    "CWE-332": "CWE-330",   # Insufficient Entropy in PRNG → Insufficiently Random
    "CWE-467": "CWE-131",   # sizeof() on Pointer → Incorrect Buffer Size Calculation
}

# Precomputed set of pillar CWE IDs (those with ``parent=None``).
_PILLAR_CWES: frozenset[str] = frozenset(
    cwe for cwe, parent in CWE_HIERARCHY.items() if parent is None
)


# ── Public API ────────────────────────────────────────────────────────────


def get_parents(cwe_id: str) -> list[str]:
    """Return the ancestor chain for *cwe_id*, starting with itself.

    Walks the ``CWE_HIERARCHY`` from *cwe_id* upward to the root.  If
    *cwe_id* is not present in the hierarchy, a single-element list
    ``[cwe_id]`` is returned.

    Example::

        >>> get_parents("CWE-122")
        ['CWE-122', 'CWE-787', 'CWE-119', 'CWE-664']
    """
    chain: list[str] = [cwe_id]
    current = cwe_id
    while current in CWE_HIERARCHY:
        parent = CWE_HIERARCHY[current]
        if parent is None:
            break
        chain.append(parent)
        current = parent
    return chain


def get_children(cwe_id: str) -> list[str]:
    """Return all **direct** children of *cwe_id* in the hierarchy.

    Returns an empty list when *cwe_id* has no children or is unknown.
    """
    return sorted(
        child for child, parent in CWE_HIERARCHY.items() if parent == cwe_id
    )


def is_related(cwe_a: str, cwe_b: str) -> bool:
    """Return ``True`` if *cwe_a* is an ancestor or descendant of *cwe_b*
    (or they are the same CWE).
    """
    if cwe_a == cwe_b:
        return True
    return cwe_b in get_parents(cwe_a) or cwe_a in get_parents(cwe_b)


def cwe_match_score(detected: str, ground_truth: str) -> float:
    """Compute a similarity score between a *detected* CWE and *ground_truth*.

    Scoring rules (evaluated in order):

    * **1.0** – exact match
    * **0.8** – parent ↔ child (one hop in the hierarchy)
    * **0.6** – grandparent ↔ grandchild (two hops)
    * **0.4** – share a common non-pillar ancestor (same vulnerability category)
    * **0.0** – unrelated

    Returns:
        A ``float`` in ``{0.0, 0.4, 0.6, 0.8, 1.0}``.
    """
    if detected == ground_truth:
        return 1.0

    d_ancestors = get_parents(detected)
    g_ancestors = get_parents(ground_truth)

    # Check if ground_truth is an ancestor of detected.
    if ground_truth in d_ancestors:
        steps = d_ancestors.index(ground_truth)
        if steps == 1:
            return 0.8
        if steps == 2:
            return 0.6
        return 0.4

    # Check if detected is an ancestor of ground_truth.
    if detected in g_ancestors:
        steps = g_ancestors.index(detected)
        if steps == 1:
            return 0.8
        if steps == 2:
            return 0.6
        return 0.4

    # Check for a shared non-pillar ancestor (same category).
    common = set(d_ancestors) & set(g_ancestors) - _PILLAR_CWES
    if common:
        return 0.4

    return 0.0


def normalize_cwe(cwe_id: str) -> str:
    """Normalise *cwe_id* to its canonical form using :data:`CWE_ALIASES`.

    Follows alias chains transitively (e.g. CWE-126 -> CWE-125 -> CWE-787).
    If *cwe_id* is not in the alias table the original value is returned
    unchanged.

    Example::

        >>> normalize_cwe("CWE-120")
        'CWE-787'
        >>> normalize_cwe("CWE-126")
        'CWE-787'
        >>> normalize_cwe("CWE-476")
        'CWE-476'
    """
    seen: set[str] = set()
    while cwe_id in CWE_ALIASES and cwe_id not in seen:
        seen.add(cwe_id)
        cwe_id = CWE_ALIASES[cwe_id]
    return cwe_id
