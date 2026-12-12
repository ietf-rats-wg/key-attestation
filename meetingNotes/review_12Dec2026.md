# Open Issues from Hannes Review of draft-ietf-rats-pkix-key-attestation

These questions came out of an editorial and terminology review of the draft in December 2026.

Section numbers refer to the current working copy, in which "Element Type" is Section 4.1 and
"Element" is Section 4.2.

## Summary

| #  | Topic                                   | Sections        | Kind of decision          |
|----|-----------------------------------------|-----------------|---------------------------|
| 1  | `timestamp` versus `iat`                | 5.6.2, 5.2.2    | Semantics and naming      |
| 2  | Profile of GeneralizedTime              | 5.5.5, 5.6.2    | Encoding                  |
| 3  | Trust in the HSM clock                  | 9.8             | Security considerations   |
| 4  | Version scheme and `oemid` forms        | 5.4.2           | Encoding                  |
| 5  | Reuse of RFC 10013                      | 5.4.2           | Scope                     |
| 6  | Profiles of this specification          | 4.1, 5.2, 6.4, 9.3 | Normative model        |
| 7  | Claim in the wrong element type         | 4.3, 5.3        | Verifier behaviour        |
| 8  | Detecting duplicate key elements        | 5.5             | Verifier behaviour        |
| 9  | Missing IANA registries                 | 4.3, 5.7, 8     | IANA                      |
| 10 | Length of the nonce                     | 5.6.1           | Encoding                  |
| 11 | PEM label                               | 5.8             | Encoding                  |
| 12 | Role of countersigners                  | 5.2.4           | Terminology and scope     |
| 13 | Presenter and the RATS models           | 3.3, 6.3, 9.5   | Architecture              |
| 14 | CNSA 2.0 citation                       | 2.3             | Reference                 |
| 15 | Lowercase "must" and "shall"            | 5.3 to 5.5      | Normative language        |

## Time

### 1. Should `timestamp` be defined as the EAT `iat` claim?

**Current text.** Section 5.6.2 says the claim is "similar to the `iat` claim in RFC 9711".
The table in Section 5.6 lists RFC 9711 as the source of the semantics. The two statements do
not agree.

**Background.** RFC 9711, Section 4.3.1 describes `iat` as the time at which the claims are
collected and the token is composed and signed. That matches "the time at which the Evidence
was generated". `iat` itself is defined in RFC 7519, Section 4.1.6 and RFC 8392, Section 3.1.6.
RFC 9711 only forbids the floating-point form. The review found two differences and no semantic one:

- The identifier is an OID here and a claim name or CBOR label in EAT.
- The encoding is GeneralizedTime here and NumericDate in EAT.

Both differences also apply to `oemid`, `hwmodel` and `uptime`, which the draft already
describes as "defined in RFC 9711 and reused".

**Question.** Can we state that `timestamp` has the same semantics as `iat` and is encoded as
GeneralizedTime? Do we also want to rename the claim to `iat`?

**Notes.**

- A rename does not change the wire format because the OID stays the same. It touches the
  table and heading in Section 5.6, Sections 5.2.2, 5.5.5 and 9.8, both ASN.1 modules, the Go
  and Python reference code and the sample pretty-prints.
- The `nonce` claim keeps its own name and is not called `eat_nonce`. Keeping `timestamp`
  would therefore be consistent as well.

### 2. Do we profile GeneralizedTime?

**Current text.** `timestamp` (Section 5.6.2) and `expiry` (Section 5.5.5) are typed as
GeneralizedTime without further constraints.

**Background.** DER permits fractional seconds in GeneralizedTime. RFC 5280, Section 4.1.2.5.2
restricts the type to UTC with a resolution of one second (`YYYYMMDDHHMMSSZ`).

**Question.** Should both claims follow RFC 5280, Section 4.1.2.5.2?

### 3. What does Section 9.8 need to say about trust in the HSM clock?

**Current text.** Section 9.8 talks about inaccurate clocks and drift. It uses passive
requirements such as "SHOULD be considered" without naming an actor.

**Gaps.**

- A hardware timer or monotonic counter yields relative time, which is what `uptime` and
  `bootcount` report. A GeneralizedTime value needs an absolute time reference in addition.
- Section 5.6.2 assumes that every Attesting Environment has a system clock. The draft does
  not say what an HSM without a set clock reports.
- The AK signature protects the reported value. It does not show that the clock was correct.
  RFC 9334, Section 10.1 says that the trustworthiness of a clock "can generally be established
  via Endorsements and typically requires additional Claims about the signer's time
  synchronization mechanism". The draft has no such claim. RFC 9711 is silent on the clock
  behind `iat`.
- Section 5.5.5 lets the device enforce `expiry` with its internal clock. Section 9.8 says the
  internal clock should not be relied on for expiration policies.

**Proposed replacement text.**

> The `timestamp` claim and the enforcement of the `expiry` claim depend on the Attester's
> notion of absolute time. Two capabilities need to be distinguished.
>
> Most HSMs have a hardware timer or a monotonic counter. Such a counter yields relative time,
> that is, durations and the ordering of events. The `uptime` and `bootcount` claims are of
> this kind. A counter alone does not yield the current date and time.
>
> A timestamp additionally requires an absolute time reference. A real-time clock provides one
> only if it was set from a trustworthy source, and it drifts unless it is corrected
> periodically. Many HSMs cannot correct their clocks. Examples are an HSM that hosts a trust
> anchor and is kept offline, and a smart card that is powered only while held against a
> reader. An HSM that synchronizes its clock over a network depends on the authenticity of that
> time source. The AK signature protects the integrity of the reported value. It does not
> establish that the clock was correct.
>
> An Attester that has no source of absolute time SHOULD omit the `timestamp` claim.
>
> A Verifier SHOULD NOT rely on the `timestamp` claim to establish freshness unless an
> Endorsement or its Appraisal Policy for Evidence gives it reason to trust the Attester's
> clock (see Section 10.1 of RFC 9334). Verifiers SHOULD instead use the `nonce` claim
> (Section 10.2 of RFC 9334) or epoch IDs (Section 10.3 of RFC 9334). Neither requires a clock
> at the Attester.
>
> For the same reason, a Relying Party SHOULD NOT assume that an HSM enforces the `expiry`
> claim.

**Questions.**

- Do we adopt text along these lines?
- Do we want a claim that reports the time source or synchronization status?
- Do we want to allow an external timestamp over the signature (RFC 3161)? See question 12.

## Claims Reused from EAT

### 4. What happens to the version scheme and the `oemid` forms?

**Current text.** Section 5.4.2 now says that the semantics come from RFC 9711 and the ASN.1
encoding is defined here. `hwversion` and `swversion` are UTF8String. `oemid` is an OCTET
STRING described as "a sequence of bytes".

**Background.**

- RFC 9711, Sections 4.2.5 and 4.2.7 define both version claims as an array
  `[version: tstr, ? scheme: $version-scheme]`. The scheme comes from the CoSWID registry in
  RFC 9393.
- RFC 9711, Section 4.2.3 defines three forms of `oemid`: 16 random bytes, a 3-byte IEEE
  identifier, and an IANA Private Enterprise Number encoded as an integer. A receiver has to
  handle all three.

**Questions.**

- Do we add an optional version scheme, or state that the scheme is omitted in this encoding?
- How is a Private Enterprise Number carried in the OCTET STRING, or is that form excluded?

### 5. Do we reuse RFC 10013 for software name and version?

**Background.** RFC 10013 (EAT Measured Component, July 2026) defines in Section 4.3.1:

```
component-id = [ name: text, ? version: version ]
version      = [ val: text, ? scheme: coswid.$version-scheme ]
```

Its `version` reuses the encoding and semantics of `sw-version-type` from RFC 9711. A measured
component also carries a digest and optionally the signing authority. RFC 10013 defines CBOR
and JSON only. Its abstract leaves other serializations, "for example, using ASN.1", to future
specifications. It does not mention `swname` or `swversion`.

**Assessment.** For a single name and version, RFC 9711 remains the fitting reference. RFC 10013
adds value only if we want more than that. Reusing it requires this document to define an ASN.1
serialization of the measured-component information model.

**Question.** Do we want a repeatable measured-component claim, so that an HSM can report
several firmware components with their digests? Today `swname` and `swversion` are not
repeatable, so exactly one image can be described.

## Verifier Behaviour

### 6. Do we need a section on profiles?

**Current text.** The working copy now gives two Verifier defaults that "a profile of this
specification" can override:

- Unrecognized element types and Claim types MUST be ignored (Section 4.1).
- Evidence that does not conform to the CMS profile MUST be rejected (Sections 5.2 and 6.4).

Section 4.1 introduces a profile in one sentence as "a document that tailors this specification
to a specific deployment or ecosystem".

**Questions.**

- Is one sentence enough, or do we want a short section on profiles in the style of RFC 9711,
  Section 6, saying what a profile may and may not change?
- Section 9.3 still says that implementations are free to add new CMS features as long as a
  legacy Verifier ignores them. That conflicts with "MUST be rejected". Which one do we keep?
- Section 5.2.2 says Attesters SHOULD NOT include other signed attributes and Verifiers MAY
  ignore or reject unknown ones. Is that the intended exception to the strict default?

### 7. What does a Verifier do with a Claim in the wrong element type?

**Current text.** Sections 4.3 and 5.3 require each Claim type to be defined for exactly one
element type. The ASN.1 module has one flat `ClaimSet`, so `claim-key-spki` inside a platform
element is syntactically valid.

**Question.** Does the Verifier reject such Evidence as malformed, or ignore the Claim? The
draft currently says neither.

### 8. How does a Verifier detect duplicate key elements?

**Current text.** Section 5.5 says a Verifier that detects several key elements "referring to
the same addressable key MUST reject the Evidence".

**Question.** What is the test? Candidates are identical `identifier` values, or any shared
`identifier` value given that the claim is repeatable. Identical `spki` values are not a test,
because the draft allows the same key material to be stored twice.

## IANA

### 9. Which registries does this document create?

**Current text.** Section 4.3 says the list of Claim types is extensible "through the IANA
registration process or private OID allocation". Section 5.7 expects vendors to "register"
additional types. Section 8 only creates the arc `1.3.6.1.5.5.TBDMOD3`.

**Gap.** There are no registries for element types, Claim types or key capabilities, no initial
contents and no registration policy.

**Questions.**

- Do we create three sub-registries under the new arc?
- Which policy from RFC 8126 applies, for example Specification Required?
- Does a registration have to state the element type, the value syntax and whether the Claim
  may be repeated?

## Encoding

### 10. Should the nonce have a minimum length?

**Current text.** `nonce` is an unbounded OCTET STRING. Section 5.6.1 calls it similar to
`eat_nonce`.

**Background.** RFC 9711, Section 4.1 requires 8 to 64 bytes and at least 64 bits of entropy.
It also allows an array of nonces, which this draft excludes.

**Question.** Do we adopt the size range of RFC 9711?

### 11. Is the PEM label "EVIDENCE" intended?

**Current text.** Section 5.8 allows a PEM-like representation with the label "EVIDENCE". It
does not cite RFC 7468.

**Background.** The encoded object is a CMS `ContentInfo`. RFC 7468, Section 9 specifies the
label "CMS" for exactly that structure.

**Question.** Do we keep our own label and say why, or do we use "CMS" and cite RFC 7468? Tools
that already handle the "CMS" label would then work unchanged.

## CMS Profile

### 12. Are countersigners Endorsers, and which unsigned attributes do we allow?

**Current text.** Section 5.2.4 says "Countersigners are not Attesters. They are Endorsers."
One named use case is an HSM in a cluster asserting that it contains the same key under the
same properties. `unsignedAttrs` may contain only countersignature attributes.

**Background.** RFC 9334, Section 4.1 defines an Endorser as an entity, typically a
manufacturer, whose Endorsements help Verifiers appraise the authenticity of Evidence. A
cluster HSM that makes a statement about its own key store acts more like an Attester.

**Questions.**

- Is Endorser the right role for every countersigner, or only for some of the use cases?
- Should `unsignedAttrs` also allow an RFC 3161 timestamp token? That would give a Verifier a
  time reference that does not depend on the HSM clock (see question 3).

## Architecture

### 13. How does the Presenter map to RFC 9334?

**Current text.** The glossary now says the role is introduced by this document, is not defined
in RFC 9334 and is unrelated to the Presenter of RFC 7800.

**Questions.**

- Can we add one sentence on how the Presenter relates to the topological models in RFC 9334,
  Section 5? One reading is that, in the certificate use case, it is the entity that relays
  Evidence in the background-check model.
- Section 6.3 says a Presenter "is expected not to" disclose Evidence it cannot parse or did
  not request. Section 9.5 uses SHOULD and SHOULD NOT for a similar check. Which strength do we
  want, and can the requirement live in one place?

## Smaller Points

### 14. Is CNSA 2.0 the right citation in Section 2.3?

**Current text.** "In some cases, such as issuing a code signing certificate [CNSA2.0] [CSBR],
a CA must ensure that the subject key is located in an HSM."

**Question.** The CA/Browser Forum requirements clearly support the sentence. Does CNSA 2.0
contain such a requirement, or should the citation be dropped? The reference entry also gives
September 2022 as the date while the URL points to a version from May 2025. The review did not
check the content of CNSA 2.0.

### 15. Which lowercase "must" and "shall" are requirements?

**Current text.** Several sentences use lowercase keywords in a way that reads as normative:

- Section 5.3: "the definition must include the type of the value".
- Section 5.4.2: "A model must be unique within a given `oemid`" and "This Claim must be
  interpreted along with the Claim `hwmodel`".
- Sections 5.4.4 and 5.4.5: "shall be sufficient to find the associated records".
- Section 5.5: "they must be different portions of the Target Environment".
- Section 5.5.3: "the definition offered in the latter shall prevail".

**Question.** For each of them, do we mean a BCP 14 requirement? If so, the keyword is
capitalized. If not, the sentence is better reworded to avoid the keyword.
