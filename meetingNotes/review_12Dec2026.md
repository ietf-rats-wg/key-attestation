# Open Issues from Hannes Review of draft-ietf-rats-pkix-key-attestation

These questions came out of an editorial and terminology review of the draft in December 2026.


## Summary

| #  | Topic                                | Affected part of the draft                     | Kind of decision        |
|----|--------------------------------------|------------------------------------------------|-------------------------|
| 1  | `timestamp` versus `iat`             | `timestamp` claim                              | Semantics and naming    |
| 2  | Profile of GeneralizedTime           | `timestamp` and `expiry` claims                | Encoding                |
| 3  | Trust in the HSM clock               | Security considerations on timestamps          | Security considerations |
| 4  | Version scheme and `oemid` forms     | `hwversion`, `swversion` and `oemid` claims    | Encoding                |
| 5  | Reuse of RFC 10013                   | `swname` and `swversion` claims                | Scope                   |
| 6  | Profiles of this specification       | Verifier rules, CMS profile                    | Normative model         |
| 7  | Claim in the wrong element type      | Information model, ASN.1 module                | Verifier behaviour      |
| 8  | Detecting duplicate key elements     | Key element                                    | Verifier behaviour      |
| 9  | Missing IANA registries              | Extensibility text, IANA considerations        | IANA                    |
| 10 | Length of the nonce                  | `nonce` claim                                  | Encoding                |
| 11 | PEM label                            | Textual encoding of Evidence                   | Encoding                |
| 12 | Role of countersigners               | Countersignatures in the CMS profile           | Terminology and scope   |
| 13 | Presenter and the RATS models        | Presenter role                                 | Architecture            |
| 14 | CNSA 2.0 citation                    | Use case on certificate issuance               | Reference               |
| 15 | Lowercase "must" and "shall"         | Claim descriptions                             | Normative language      |

## Time

### 1. Should `timestamp` be defined as the EAT `iat` claim?

**What the draft says.** The description of the `timestamp` claim calls it "similar to the
"iat" claim in RFC 9711". The table of transaction claims lists RFC 9711 as the source of the
semantics of `timestamp`. The two statements do not agree.

**Background.** RFC 9711, Section 4.3.1 describes `iat` as the time at which the claims are
collected and the token is composed and signed. That matches the draft's "time at which the
Evidence was generated". `iat` itself is defined in RFC 7519, Section 4.1.6 and RFC 8392,
Section 3.1.6. RFC 9711 only forbids the floating-point form. The review found two differences
and no semantic one:

- The identifier is an OID in the draft and a claim name or CBOR label in EAT.
- The encoding is GeneralizedTime in the draft and NumericDate in EAT.

Both differences also apply to `oemid`, `hwmodel` and `uptime`, which the draft describes as
defined in RFC 9711 and reused.

**Question.** Can we state that `timestamp` has the same semantics as `iat` and is encoded as
GeneralizedTime? Do we also want to rename the claim to `iat`?

**Notes.**

- A rename does not change the wire format because the OID stays the same. It touches every
  place that names the claim: the table of transaction claims, the claim description, the
  rule that forbids the CMS `signing-time` attribute, the `expiry` claim, the security
  considerations on timestamps, both ASN.1 modules, the Go and Python reference code and the
  sample pretty-prints.
- The `nonce` claim keeps its own name and is not called `eat_nonce`. Keeping `timestamp`
  would therefore be consistent as well.

### 2. Do we profile GeneralizedTime?

**What the draft says.** The claims `timestamp` and `expiry` are typed as GeneralizedTime
without further constraints.

**Background.** DER permits fractional seconds in GeneralizedTime. RFC 5280, Section 4.1.2.5.2
restricts the type to UTC with a resolution of one second (`YYYYMMDDHHMMSSZ`).

**Question.** Should both claims follow RFC 5280, Section 4.1.2.5.2?

### 3. What do the security considerations need to say about trust in the HSM clock?

**What the draft says.** The security considerations on timestamps and HSMs talk about
inaccurate clocks and drift. They use passive requirements such as "SHOULD be considered"
without naming an actor.

**Gaps.**

- A hardware timer or monotonic counter yields relative time, which is what the `uptime` and
  `bootcount` claims report. A GeneralizedTime value needs an absolute time reference in
  addition.
- The description of `timestamp` refers to "the internal system clock of the Attesting
  Environment" and so assumes that every Attesting Environment has one. The draft does not say
  what an HSM without a set clock reports.
- The AK signature protects the reported value. It does not show that the clock was correct.
  RFC 9334, Section 10.1 says that the trustworthiness of a clock "can generally be established
  via Endorsements and typically requires additional Claims about the signer's time
  synchronization mechanism". The draft has no such claim. RFC 9711 is silent on the clock
  behind `iat`.
- The description of `expiry` lets the device enforce the expiry with its internal clock. The
  security considerations say the internal clock should not be relied on for expiration
  policies.

**Proposed replacement for the security considerations on timestamps and HSMs.**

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

**What the draft says.** The platform claims `oemid`, `hwmodel`, `hwversion`, `swname`,
`swversion`, `dbgstat`, `uptime` and `bootcount` are taken from RFC 9711. In the ASN.1 module,
`hwversion` and `swversion` are UTF8String and `oemid` is an OCTET STRING. The text describes
`oemid` as "a sequence of bytes".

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

**What the draft says.** The platform claims `swname` and `swversion` reference RFC 9711.
Neither claim may be repeated, so exactly one firmware image can be described.

**Background.** RFC 10013 (EAT Measured Component, July 2026), Section 4.3.1 defines:

```
component-id = [ name: text, ? version: version ]
version      = [ val: text, ? scheme: coswid.$version-scheme ]
```

Its `version` reuses the encoding and semantics of `sw-version-type` from RFC 9711. A measured
component also carries a digest and optionally the signing authority. RFC 10013 defines CBOR
and JSON only. Its abstract leaves other serializations, "for example, using ASN.1", to future
specifications. It does not mention `swname` or `swversion`.

**Assessment.** For a single name and version, RFC 9711 remains the fitting reference. RFC 10013
adds value only if we want more than that. Reusing it requires our document to define an ASN.1
serialization of the measured-component information model.

**Question.** Do we want a repeatable measured-component claim in the platform element, so that
an HSM can report several firmware components with their digests?

## Verifier Behaviour

### 6. Do we need a section on profiles?

**Background.** The draft gave conflicting rules for two Verifier situations. For unrecognized
element and claim types it said SHOULD ignore in one place and MAY ignore in another. For
Evidence outside the CMS profile it said MAY reject in one place and MUST reject in another.

**Proposal from the review.** Give each situation one default that "a profile of this
specification" can override:

- Unrecognized element types and claim types MUST be ignored.
- Evidence that does not conform to the CMS profile MUST be rejected.

A profile would be introduced in one sentence as "a document that tailors this specification
to a specific deployment or ecosystem".

**Questions.**

- Do we agree with these two defaults?
- Is one sentence on profiles enough, or do we want a short section in the style of RFC 9711,
  Section 6, saying what a profile may and may not change?
- The security considerations on drift from CMS say that implementations are free to add new
  CMS features as long as a legacy parser ignores them. That conflicts with "MUST be rejected".
  Which one do we keep?
- The rules for signed attributes say that other signed attributes SHOULD NOT be included and
  that Verifiers MAY ignore or reject unknown ones. Is that the intended exception to the
  strict default?

### 7. What does a Verifier do with a claim in the wrong element type?

**What the draft says.** The information model requires each claim type to be defined for
exactly one element type. The ASN.1 module has one flat `ClaimSet`, so for example
`claim-key-spki` inside a platform element is syntactically valid.

**Question.** Does the Verifier reject such Evidence as malformed, or ignore the claim? The
draft says neither.

### 8. How does a Verifier detect duplicate key elements?

**What the draft says.** A Verifier that detects several key elements "referring to the same
addressable key MUST reject the Evidence".

**Question.** What is the test? Candidates are identical `identifier` values, or any shared
`identifier` value given that the claim is repeatable. Identical `spki` values are not a test,
because the draft allows the same key material to be stored twice.

## IANA

### 9. Which registries does this document create?

**What the draft says.** The information model says the list of claim types is extensible
"through the IANA registration process or private OID allocation". The text on additional
element and claim types expects vendors to "register" additional types. The IANA
considerations only create the arc `1.3.6.1.5.5.TBDMOD3`.

**Gap.** There are no registries for element types, claim types or key capabilities, no initial
contents and no registration policy.

**Questions.**

- Do we create three sub-registries under the new arc?
- Which policy from RFC 8126 applies, for example Specification Required?
- Does a registration have to state the element type, the value syntax and whether the claim
  may be repeated?

## Encoding

### 10. Should the nonce have a minimum length?

**What the draft says.** The `nonce` claim is an unbounded OCTET STRING. Its description calls
it similar to `eat_nonce`.

**Background.** RFC 9711, Section 4.1 requires 8 to 64 bytes and at least 64 bits of entropy.
It also allows an array of nonces, which our draft excludes.

**Question.** Do we adopt the size range of RFC 9711?

### 11. Is the PEM label "EVIDENCE" intended?

**What the draft says.** The text on encoding allows a PEM-like representation with the label
"EVIDENCE". It does not cite RFC 7468.

**Background.** The encoded object is a CMS `ContentInfo`. RFC 7468, Section 9 specifies the
label "CMS" for exactly that structure.

**Question.** Do we keep our own label and say why, or do we use "CMS" and cite RFC 7468? Tools
that already handle the "CMS" label would then work unchanged.

## CMS Profile

### 12. Are countersigners Endorsers, and which unsigned attributes do we allow?

**What the draft says.** The text on countersignatures states that countersigners are not
Attesters but Endorsers. One named use case is an HSM in a cluster asserting that it contains
the same key under the same properties. `unsignedAttrs` may contain only countersignature
attributes.

**Background.** RFC 9334, Section 4.1 defines an Endorser as an entity, typically a
manufacturer, whose Endorsements help Verifiers appraise the authenticity of Evidence. A
cluster HSM that makes a statement about its own key store acts more like an Attester.

**Questions.**

- Is Endorser the right role for every countersigner, or only for some of the use cases?
- Should `unsignedAttrs` also allow an RFC 3161 timestamp token? That would give a Verifier a
  time reference that does not depend on the HSM clock (see question 3).

## Architecture

### 13. How does the Presenter map to RFC 9334?

**What the draft says.** The draft introduces the Presenter as the role that initiates Evidence
generation at the Attester and passes the Evidence to the Verifier.

**Background.** RFC 9334 does not define this role. RFC 7800, Section 2 uses the same word for
a different thing, namely the party that proves possession of a key. The review proposes to
say both in the terminology entry.

**Questions.**

- Can we add one sentence on how the Presenter relates to the topological models in RFC 9334,
  Section 5? One reading is that, in the certificate use case, it is the entity that relays
  Evidence in the background-check model.
- The processing rules say a Presenter "is expected not to" disclose Evidence that it cannot
  parse or that contains more than it requested. The privacy considerations use SHOULD and
  SHOULD NOT for a similar check. Which strength do we want, and can the requirement live in
  one place?

## Smaller Points

### 14. Is CNSA 2.0 the right citation in the use case on certificate issuance?

**What the draft says.** "In some cases, such as issuing a code signing certificate [CNSA2.0]
[CSBR], a CA must ensure that the subject key is located in a Hardware Security Module (HSM)."

**Question.** The CA/Browser Forum requirements clearly support the sentence. Does CNSA 2.0
contain such a requirement, or should the citation be dropped? The reference entry also gives
September 2022 as the date while the URL points to a version from May 2025. The review did not
check the content of CNSA 2.0.

### 15. Which lowercase "must" and "shall" are requirements?

**What the draft says.** Several sentences use lowercase keywords in a way that reads as
normative:

- On defining claim types: "the definition must include the type of the value".
- On `hwmodel`: "A model must be unique within a given" `oemid`.
- On `hwversion`: the claim "must be interpreted along with" the claim `hwmodel`.
- On `fipsmodule` and `ccmoduleid`: the information "shall be sufficient" to find the records
  in the certification databases.
- On key elements: "they must be different portions of the Target Environment".
- On the PKCS #11 key attributes: "the definition offered in the latter shall prevail".

**Question.** For each of them, do we mean a BCP 14 requirement? If so, the keyword is
capitalized. If not, the sentence is better reworded to avoid the keyword.
