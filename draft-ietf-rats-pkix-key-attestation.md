---
title: Evidence Encoding for Hardware Security Modules
abbrev: Evidence Encoding for HSMs
docname: draft-ietf-rats-pkix-key-attestation-latest

category: std
consensus: true
submissiontype: IETF

ipr: trust200902
area: "Security"
workgroup: "RATS"
keyword:
  - Internet-Draft
  - RATS
  - PKIX
  - HSM
coding: utf-8

stand_alone: yes
pi:
  rfcedstyle: yes
  toc: yes
  tocindent: yes
  sortrefs: yes
  symrefs: yes
  strict: yes
  comments: yes
  inline: yes
  text-list-symbols: -o*+
  docmapping: yes
  toc_levels: 4
venue:
  group: RATS
  type: Working Group
  mail: rats@ietf.org
  arch: https://datatracker.ietf.org/wg/rats/about/
  github: "ietf-rats-wg/key-attestation"
  latest: "https://ietf-rats-wg.github.io/key-attestation/draft-ietf-rats-pkix-key-attestation.html"

author:
  - name: Jean-Pierre Fiset
    org: Crypto4A Inc.
    abbrev: Crypto4A
    street: 1550A Laperriere Ave
    city: Ottawa, Ontario
    country: Canada
    code: K1Z 7T2
    email: jp@crypto4a.com

  - name: Mike Ounsworth
    org: Cryptic Forest Software
    abbrev: Cryptic Forest
    city: Sioux Lookout
    country: Canada
    email: mike@ounsworth.ca

  - name: Hannes Tschofenig
    org: University of the Bundeswehr Munich
    abbrev: UniBw M.
    city: Neubiberg
    region: Bavaria
    country: Germany
    code: 85579
    email: hannes.tschofenig@gmx.net

  - name: Henk Birkholz
    org: Fraunhofer SIT
    email: henk.birkholz@ietf.contact

  - name: Monty Wiseman
    country: United States of America
    email: monty@iomt.dev
  -
    ins: N. Smith
    name: Ned Smith
    org:
    country: United States
    email: ned.smith.ietf@gmail.com

normative:
  RFC9334:
  RFC5280:
  RFC5652:
  RFC6268:
  RFC5035:
  RFC5912:
  RFC9711:
  RFC4648:
  X680:
    title: "Information technology — ASN.1: Specification of basic notation"
    author:
      - org: ITU-T
    target: https://www.itu.int/rec/T-REC-X.680
  X690:
    title: "Information technology — ASN.1 encoding rules: BER, CER, DER"
    author:
      - org: ITU-T
    target: https://www.itu.int/rec/T-REC-X.690

informative:
  RFC5612:
  RFC5752:
  RFC6024:
  RFC7800:
  I-D.ietf-lamps-csr-attestation:
  I-D.ounsworth-rats-privacy-framework:
  CNSA2.0:
    title: "Commercial National Security Algorithm Suite 2.0"
    author:
      - org: National Security Agency
    date: 2022-09
    target: https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF
  CSBR:
    title: "Baseline Requirements for the Issuance and Management of Publicly-Trusted Code Signing Certificates Version 3.8"
    author:
      - org: CA/Browser Forum
    target: https://cabforum.org/working-groups/code-signing/documents/
  ISO19790:
    title: "Information technology — Security techniques — Security requirements for cryptographic modules"
    author:
      - org: ISO/IEC
    seriesinfo:
      ISO/IEC: 19790:2012
    target: https://www.iso.org/standard/52906.html
  SP800-140B:
    title: "Cryptographic Module Validation Program (CMVP) Security Policy Requirements: CMVP Validation Authority Updates to ISO/IEC 24759 and ISO/IEC 19790 Annex B"
    author:
      - org: NIST
    seriesinfo:
      NIST SP: 800-140B Rev. 1
    target: https://csrc.nist.gov/pubs/sp/800/140/b/r1/final
  FIPS140-3-IG:
    title: "Implementation Guidance for FIPS 140-3 and the Cryptographic Module Validation Program"
    author:
      - org: NIST and CCCS
    date: 2026-08-19
    target: https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf
  CMVP:
    title: "Cryptographic Module Validation Program — Validated Modules"
    author:
      - org: NIST
    target: https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules/search
  FIPS140-3:
    title: "Security Requirements for Cryptographic Modules"
    author:
      - org: NIST, Information Technology Laboratory
    seriesinfo:
      FIPS: 140-3
    target: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.140-3.pdf
  FIPS140-2:
    title: "Security Requirements for Cryptographic Modules"
    author:
      - org: NIST, Information Technology Laboratory
    seriesinfo:
      FIPS: 140-2
    target: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.140-2.pdf
  CC2022P1:
    title: "Common Criteria for Information Technology Security Evaluation Part 1: Introduction and general model"
    author:
      - org: Common Criteria
    date: 2022-11
    target: https://www.commoncriteriaportal.org/files/ccfiles/CC2022PART1R1.pdf
  CC2022P5:
    title: "Common Criteria for Information Technology Security Evaluation Part 5: Pre-defined packages of security requirements"
    author:
      - org: Common Criteria
    date: 2022-11
    target: https://www.commoncriteriaportal.org/files/ccfiles/CC2022PART5R1.pdf
  PKCS11:
    title: "PKCS #11 Specification Version 3.2"
    author:
      - name: Dieter Bong
      - name: Greg Scott
      - org: OASIS PKCS 11 TC
    date: 2026-06-03
    target: https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/os/pkcs11-spec-v3.2-os.html
  Caliptra:
    title: "Caliptra: A Datacenter System on a Chip (SoC) Root of Trust (RoT)"
    author:
      - org: CHIPS Alliance
    target: https://github.com/chipsalliance/Caliptra/blob/main/doc/Caliptra.md
  DICE.Attest:
    title: "DICE Attestation Architecture, Version 1.1, Revision 18"
    author:
      - org: Trusted Computing Group
    date: 2024-01-06
    target: https://trustedcomputinggroup.org/wp-content/uploads/DICE-Attestation-Architecture-Version-1.1-Revision-18_pub.pdf
  SPDM:
    title: "Security Protocol and Data Model (SPDM) Specification, Version 1.4.0"
    author:
      - org: DMTF
    date: 2025-05-15
    seriesinfo:
      DMTF: DSP0274
    target: https://www.dmtf.org/sites/default/files/standards/documents/DSP0274_1.4.0.pdf
  TPM2.0:
    title: "Trusted Platform Module 2.0 Library Specification, Version 185"
    author:
      - org: Trusted Computing Group
    date: 2026-03
    target: https://trustedcomputinggroup.org/resource/tpm-library-specification/

entity:
  SELF: "RFCthis"

--- abstract

This document specifies a vendor-agnostic format for Evidence produced and verified within a Public Key Infrastructure using X.509 (PKIX) context.
The Evidence produced this way includes Claims collected about a cryptographic module, such as a Hardware Security
Module (HSM),
and elements found within it such as cryptographic keys.

One scenario envisaged is that the state information about the cryptographic module can be securely presented
to a remote operator or auditor in a vendor-agnostic verifiable format.
A more complex scenario would be to submit this Evidence to a Certification Authority to aid in determining
whether the storage properties of a key meet the requirements of a given certificate profile.

--- middle

# Introduction

This document specifies a vendor-agnostic Evidence format for remote attestation in PKIX-based environments, with a focus on Hardware Security Modules (HSMs)
and cryptographic keys managed by such devices. The format enables an Attester to convey measured platform and key properties to a Verifier and, ultimately,
to a Relying Party in a form that integrates with existing X.509-based trust infrastructures.

Concretely, this specification defines:

* A new Cryptographic Message Syntax (CMS) content type, `id-ct-pkixEvidence`, and a profile of CMS `SignedData` {{RFC5652}} that carries it, signed by an Attestation Key (AK) and optionally countersigned.

* A data model of elements and Claims organized around transaction, platform, and key elements, identified by Object Identifiers (OIDs).

* Encoding and signature-verification processing rules for PKIX Evidence.

The design is intentionally PKIX-native. Abstract Syntax Notation One (ASN.1) and the Distinguished Encoding Rules (DER) are used to align with existing certificate tooling, Certification Authority (CA) workflows, and HSM implementations where non-ASN.1 formats are less common.

This document does not define a transport protocol for carrying Evidence, does not define the Verifier's Appraisal Policy for Evidence, and
does not standardize device-internal authentication/authorization mechanisms. It defines the data model and cryptographic container
so that such mechanisms can be applied consistently across deployments.


# Use Cases

This section covers use cases that motivated the development of this specification.


## Continuous Assurance

There are situations where it is necessary to verify the current running state of an HSM as part of operational or
auditing procedures. For example, there are devices that are certified to work in an environment only if certain
versions of the firmware are loaded or only if user keys are protected with specific policies.

The Evidence format offered by this specification allows a platform to report its firmware level along with
other collected Claims necessary in critical deployments.


## Key import and HSM clustering

Consider that an HSM is being added to a logical HSM cluster. Part of the onboarding process involves
the newly-added HSM providing Evidence of its running state, for example that it is a genuine device from
the same manufacturer as the existing clustered HSMs, its firmware patch level, and its Federal Information Processing Standards (FIPS) mode.
It could also be required to provide information about any system-level keys required to establish
secure cluster communication. In this scenario, the Verifier and Relying Party will typically be other HSMs in the cluster
deciding whether or not to admit the new HSM.

A related scenario is when performing a key migration across HSMs.
If the key being migrated is associated with certain properties, for example an environment running in FIPS mode at
FIPS Level 3, and the key is set to certain protection properties such as Non-Exportable and Dual-Control,
then the HSM might wish to verify that the key was previously stored under the same conditions.
This specification provides an Evidence format with sufficient details to support this type of
implementation across HSM vendors.

These scenarios motivate the design requirements to have an ASN.1 based Evidence format and a data model that
more closely matches typical HSM architecture since, as shown in both scenarios,
an HSM is acting as Verifier and Relying Party.


## Attesting subject of a certificate issuance

Prior to a CA issuing a certificate on behalf of a subject, a number of procedures
are required to verify that the subject of the certificate is associated with the key that is certified.
In some cases, such as issuing a code signing certificate {{CNSA2.0}} {{CSBR}}, a CA must ensure that
the subject key is located in an HSM.

The Evidence format offered by this specification is designed to carry the information necessary for a CA to
assess the location of the subject key along with a number of commonly-required attributes. More specifically, a CA could
determine which HSM was used to generate the subject key, whether this device adheres
to certain jurisdiction policies (such as FIPS mode) and the constraints applied to the key (such as whether it is extractable).
The use of Evidence in a certification request is specified in {{I-D.ietf-lamps-csr-attestation}}.

For relatively simple HSM devices, storage properties such as `extractable` may always be false for all keys
since the devices are not capable of key export. In this case, the corresponding Claims always carry the same values. However, more complex HSM devices require a more elaborate Evidence format that encompasses the
mutability of these attributes.

Also, a client requesting a key attestation might wish to scope down the content of the produced Evidence as
the HSM contains much more information than that which is relevant to the transaction.
Not reducing the scope of the generated Evidence could, in some scenarios, constitute a privacy violation.


# Conventions and Terminology {#terminology}

{::boilerplate bcp14-tagged}

This specification uses a necessary mixture of Public Key Infrastructure (PKI) terminology and RATS Architecture definitions
in order to map concepts between the two domains.

The reader is assumed to be familiar with the vocabulary and concepts
defined in the RATS Architecture ({{RFC9334}}) such as Attester,
Relying Party, and Verifier.

The reader is assumed to be familiar with common vocabulary and concepts
defined in {{RFC5280}} such as certificate, signature, attribute, verification and validation.

In order to avoid confusion, this document generally
capitalizes RATS terms such as Attester, Relying Party, and Claim.
Therefore, for example, a "Verifier"
should be assumed to be an entity that checks the validity of Evidence as per {{RFC9334}},
whereas a "verifier" could be a more general reference to a PKI entity that checks
the validity of an X.509 certificate or other digital signature as per {{RFC5280}}.

The following terms are used in this document:

{: vspace="0"}

Attestation Key (AK):
: Cryptographic key controlled solely by the Attester and used only for the purpose
of producing Evidence. In other words, it is used to digitally sign the Claims collected by
the Attester. See also Section 12.1 of {{RFC9334}}.

Attester:
: The term Attester is used as defined in {{RFC9334}}. In this specification, the terms
Attester, platform and HSM are used interchangeably.

Attesting Environment:
: As described in Section 3.1 of {{RFC9334}}, the Attesting Environment collects the information to be represented
in Claims. In practical terms, an implementation may be designed with services to perform this function.
To remain consistent with the RATS Architecture, the term "Attesting Environment" is used throughout
this specification.

Evidence:
: The term Evidence is used as defined in {{RFC9334}}. In this specification, it
refers to Claims, encoded according to the format defined within this document, and signed using
an AK.

Hardware Security Module (HSM):
: A physical computing device that safeguards and manages secrets, such as cryptographic keys,
and performs cryptographic operations based on those secrets.
This specification takes a broad definition of what counts as an HSM to include smartcards,
USB tokens, TPMs, cryptographic co-processors (Peripheral Component Interconnect cards) and "enterprise-grade" or "cloud-service grade" HSMs
(possibly rack mounted). A similarly generic use of the term can be found in {{I-D.ietf-lamps-csr-attestation}}.

Key Attestation:
: Process of producing Evidence containing Claims pertaining to user keys found within an HSM. In
general, the Claims include enough information about a user key and its hosting platform to allow
a Relying Party to make judicious decisions about the key, such as whether to issue a certificate for the key.

PKIX:
: Public Key Infrastructure based on X.509 certificates. Refers to the framework of technology, policies and
procedures used to manage and distribute digital certificates based on {{RFC5280}} and related specifications.

RATS:
: Remote ATtestation procedureS. Refers to a working group within IETF and all the documents developed
under this umbrella of efforts. This specification is developed using concepts developed in RATS but more
particularly refers to the RATS Architecture as introduced in {{RFC9334}}.

Platform:
: The module or device that embodies the Attester.

Platform Attestation:
: Process of producing Evidence containing Claims pertaining to measured values associated with the platform itself. In general, the Claims include
enough information about the platform to allow a Relying Party to make judicious decisions about the
platform, such as those carried out during audit reviews.

Presenter:
: Role that facilitates communication between the Attester and the Verifier. The
Presenter initiates the operation of generating Evidence at the Attester and
passes the generated Evidence to the Verifier. This role is introduced by this
document. It is not defined in {{RFC9334}} and is unrelated to the term Presenter in {{RFC7800}}.

Target Environment:
: As described in Section 3.1 of {{RFC9334}}, the Target Environment is the environment from which the
Attesting Environment collects Claims. In this specification, it comprises the state of the HSM that
is observed by the Attesting Environment, such as the platform and the user keys it hosts.

Trust Anchor:
: As defined in {{RFC6024}}, a Trust Anchor
"represents an authoritative entity via a public key and
associated data. The public key is used to verify digital
signatures, and the associated data is used to constrain the types
of information for which the trust anchor is authoritative." The
Trust Anchor may be a certificate, a raw public key, or other
structure, as appropriate.

Trusted Platform Module (TPM):
: A tamper-resistant processor generally located on a computer's motherboard used to enhance attestation
functions for the hosting platform as defined by the Trusted Computing Group. TPMs are very specialized HSMs and generally use
other Evidence formats than the one presented in this specification.

User Key:
: A user key is a key hosted by an HSM (the platform) and intended to be used by a client
of the HSM. Other terms used for a user key are "application key", "client key" or "operational key".
Access to and operations on a user key are controlled by the HSM.

## Claims and measurements in generated Evidence

The RATS Architecture {{RFC9334}} states that Evidence is made up of Claims and that a Claim is "a piece of
asserted information, often in the form of a name/value pair". The RATS Architecture also mentions
the concept of "measurements" that "can describe a variety of attributes of system components, such
as hardware, firmware, BIOS, software, etc., and how they are hardened."

Some HSMs have a large amount of memory and can therefore contain a substantial number of elements that
can be observed independently by the Attesting Environment. Each of those elements, in turn, can contain a
number of measurable attributes.

A certain level of complexity arises as multiple elements of the same class can be reported simultaneously in generated
Evidence. In this case, multiple similar Claims are reported simultaneously but associated with different elements.

For example, two independent user keys could be reported simultaneously in Evidence. Each key is associated with a
SubjectPublicKeyInfo (SPKI). The measured values for the SPKI of the respective keys are different.

To that end, in this specification, the Claims are organized as collections where each Claim is the association of
a Claim type with the measured value. The collections, in turn, are organized by "elements". An element represents a
logical portion of the Target Environment that is observed by the Attesting Environment.

The grouping of Claims into elements divides a large addressable space into
portions recognizable by the user. More importantly, it curtails the produced Evidence to portions of the
Target Environment that relate to the needs of the Verifier. See {{sec-cons-privacy}}.


## Attestation Key Certificate Chain {#sec-ak-chain}

The data format in this specification represents Evidence and
requires a third-party Endorsement in order to establish trust. Part of this
Endorsement is the AK certificate, which chains to a Trust Anchor. The AK
signs the Evidence. In practice the Trust Anchor usually is a
manufacturing CA belonging to the device vendor which proves
that the device is genuine and not counterfeit. The Trust Anchor can also belong
to the device operator as would be the case when the AK certificate is replaced
as part of onboarding the device into a new operational environment.

The AK certificate associated with the AK that signs the Evidence has the following constraints:

* The certificate MUST include the Extended Key Usage (EKU) certificate extension containing `id-kp-attestationKey`, as defined in this specification.

* The `KeyUsage` extension MUST have the `digitalSignature` bit set.

An EKU that includes only a single KeyPurposeId of `id-kp-attestationKey` SHOULD be marked as `critical`.
The reasoning here is that the usage of a true AK is constrained by the security module that
contains it. Presenting non-attestation data for validation by this AK public key should always fail.

An EKU that includes a KeyPurposeId of `id-kp-attestationKey` along with other attestation-related
KeyPurposeIds SHOULD NOT be marked as critical.

These constraints apply to the certificate of the AK that produces the `SignerInfo` in the `SignedData`
(see {{sec-cms-profile}}). They do not apply to the certificates of countersigners
(see {{sec-cms-countersignatures}}), which are not Attesters.

## Presenter Role {#presenter}

This specification introduces the role of "Presenter" as shown in {{fig-presenter}}. The Presenter is the role that initiates the generation of
Evidence. Since HSMs are generally servers (client/server relationship) or peripherals (controller/peripheral relationship), a Presenter is
required to launch the process of creating the Evidence and capturing it to forward it to the Verifier.

~~~ aasvg
+-----------------------------+
|  Attester (HSM)             |
|                             |
|      +------------------+   |
|      | Target           |   |
|      | Environment      |   |
|      | (Elements &      |   |
|      |  values)         |   |
|      +-------+----------+   |
|              |              |
|              | Collect      |
|              | Claims(3)    |
|              v              |
|      +------------------+   |
|      | Attesting        |   |
|      | Environment      |   |
|      +--------+---------+   |
|            ^  |             |
|            |  |             |
+------------+--+-------------+
             |  |
 Attestation |  |   Evidence(4)
 Request(2)  |  |
             |  v
     +----------------+   Nonce(1)  +------------+
     |                |<------------|            |
     |    Presenter   |             |  Verifier  |
     |                |------------>|            |
     +----------------+ Evidence(5) +------------+
~~~
{: #fig-presenter title="Evidence Generation and Conveyance via the Presenter"}


The process of generating Evidence generally starts with a nonce, which is used to ensure the freshness of the Evidence
(see Section 10.2 of {{RFC9334}}). If a nonce is used, it is provided to the Presenter (1). {{fig-presenter}} shows the Verifier
as the source of the nonce. This specification does not constrain which entity generates the nonce (see {{sec-nonce}}).

An Attestation Request (request) is assembled by the Presenter and submitted to the HSM (2). The Attesting Environment parses the request and
collects the appropriate measurements from the Target Environment (3).

The Attesting Environment produces Evidence based on the collected information and returns it to the Presenter for distribution (4). Finally, the
Presenter forwards the Evidence to the Verifier (5).

In {{fig-presenter}}, the HSM is represented as being composed of an Attesting Environment and a Target Environment. This representation is offered
as a simplified view and implementations are not required to adhere to this separation of concerns.

{{fig-presenter}} depicts the position of the Presenter as an intermediate role between the Attester and the Verifier.
The role of "Presenter" is privileged as it controls the Claims included in the Evidence being generated by the Attester. However, the role is not "trusted" as
the Verifier does not have to take into account the participation of the Presenter as part of the function of appraising the Evidence.

The Attestation Request is a message used by the Presenter to specify the elements and the associated Claims that are included by the Attester in the
generated Evidence. If a nonce is supplied, it MUST be included in the Attestation Request for the Attester to include in the Evidence.

The nature and format of the Attestation Request is not dictated by this specification.

# Information Model {#sec-info-model}

The Evidence format is composed of two main sections:

* An Evidence description which describes the list of reported elements.

* A signature section where a digital signature is offered to prove the origin of the
  Evidence description and maintain its integrity.

The signature section is realized using CMS `SignedData`, as described in {{sec-data-model}}. The remainder of this section
deals with the way the information is organized to form the Evidence description.

The Evidence description is associated with elements to help with the organization and comprehension
of the information. Elements are portions of the Target Environment observed by the Attesting
Environment. Each element, in turn, is associated with a collection of Claims that describes the attributes
of the element.

Therefore, the Evidence description is composed of a set of elements and each element is composed
of a Claim set.

{{fig-info-model}} summarizes the relationships between the Evidence description, elements, Claims and their types.

~~~ aasvg

+----------------------+
| Evidence description |
| (PkixEvidence)       |
+----------+-----------+
           | 1
           | contains
           | 1..n
+----------+-----------+                        +----------------------+
| Element              | 0..n  is of type   1   | Element Type         |
| (ReportedElement)    +------------------------+ (OID)                |
+----------+-----------+                        +----------+-----------+
           | 1                                             | 1
           | contains                                      | is defined for
           | 1..n                                          | 0..n
+----------+-----------+                        +----------+-----------+
| Claim                | 0..n  is of type   1   | Claim Type           |
| (ReportedClaim)      +------------------------+ (OID, value syntax   |
| value                |                        | and multiplicity)    |
+----------------------+                        +----------------------+
~~~
{: #fig-info-model title="Relationship between Elements, Claims and their Types"}

## Elements and Element Types

An element is a logical construct that refers to a physical or logical component of the Target Environment's state. In general, an
element refers to a component recognized by users of the HSM, such as a user key or the platform itself.
An element of a given element type and contains a collection of Claims. The element type
describes the class of the element while the collection of Claims describes its state.

An element MUST be reported at most once in an Evidence description. The Evidence description can
have multiple elements of the same type (for example reporting multiple keys), but each
element MUST relate to a different portion of the Target Environment.

This specification defines three element types:

* Platform : This element holds Claims that describe the state of the platform (or device)
  itself. Elements of this type hold Claims that are global
  in nature within the Target Environment.

* Key : The elements of this type represent a cryptographic key protected within the
  Target Environment and hold Claims that describe that specific key.

* Transaction : This element is abstract in nature since it is associated with Claims
  that do not describe portions of the Target Environment. Instead, these Claims
  relate to the Evidence-generation transaction, such as a `nonce` to support freshness.

By using OIDs for specifying element types, this format is inherently extensible to allow implementers to report on
elements found in their implementation and not covered by this specification.
Implementers of this specification MAY define new custom or proprietary element types and
place them alongside the standardized elements, or define new Claim types
and place them inside standardized elements.

The handling of unrecognized element types and Claim types can be specified by a profile of
this specification, that is, a document that tailors this specification to a specific deployment
or ecosystem. Unless such a profile specifies different handling, Verifiers MUST ignore
unrecognized element types and Claim types and continue processing normally.
In other words, if a given Evidence would have been acceptable without the
unrecognized elements or Claims, then it is still acceptable with them.


## Claims and Claim Types

Each Claim found in an element is composed of a Claim type and a value.
Each Claim describes a portion of the state from the associated element. For example,
a platform element could have a Claim which indicates the firmware version currently running.
Another example is a key element with a Claim that reports whether the key is extractable
or not.

A value provided by a Claim is to be interpreted within the context
of its element and in relation to the Claim type.

A Claim type MUST be defined for a specific element type to reduce
confusion when it comes to interpretation of the value. In other words, a specific Claim type MUST
NOT be used by multiple element types. For example, if a concept of "revision" is applicable to a platform
and a key, the Claim for one element type (platform revision) should have a different identifier
from the one for the other element type (key revision).

The nature of the value (boolean, integer, string, bytes) and its format are dependent on the Claim type.

This specification defines a limited set of Claim types. However, the list is extensible
through the IANA registration process or private OID allocation, enabling implementers to
report additional Claims not covered by this specification.

As for elements, the number of Claims reported within an element, and their respective type, is
left to the implementer and should be tailored to the intended use and authorized recipient of the Evidence.

Some Claim types permit multiple Claims of that type within an element. Others do not. For example, for a
platform element, there can only be one "firmware version" Claim. Therefore, the associated Claim
MUST NOT be repeated as it may lead to confusion. Other Claim definitions can allow
multiple independent values. Therefore, the definition of a Claim specifies whether or not multiple copies of that
Claim are allowed within an element's Claim set.

If a Verifier detects, within a single element, multiple copies of a Claim type that should not
be repeated, it MUST reject the Evidence as malformed. Since a Verifier ignores
unrecognized Claim types by default, it is possible that a potential rejection is missed.

If a Verifier encounters, within the context of an element, a repeated Claim for a type where
it is allowed, it MUST treat each one as an independent Claim and MUST NOT
consider later ones to overwrite the previous one.

# Data Model {#sec-data-model}

This section describes the data model associated with generated Evidence. For ease of
deployment within the target ecosystem, ASN.1 definitions {{X680}} and DER encoding
{{X690}} are used. A complete ASN.1 module is provided in {{sec-asn1-mod}}.

Evidence is conveyed using CMS {{RFC5652}}. The Evidence description
is defined as a new CMS content type, which is then signed using a profile of CMS `SignedData` (see {{sec-cms-profile}}).
The CMS structures themselves, such as `ContentInfo`, `SignedData`, `EncapsulatedContentInfo` and `SignerInfo`, are used
as defined in {{RFC5652}}. This document only specifies how their fields are populated.

## Evidence Content Type {#sec-cms-content}

The content type specific to this document, as ASN.1 fragments, is:

~~~ asn.1
id-ct-pkixEvidence OBJECT IDENTIFIER ::= {
    iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs-9(9)
    smime(16) ct(1) TBD }

ct-pkixEvidence CONTENT-TYPE ::= {
    TYPE PkixEvidence IDENTIFIED BY id-ct-pkixEvidence }

PkixEvidence ::= SEQUENCE {
    version           INTEGER (1),
    reportedElements  SEQUENCE SIZE (1..MAX) OF ReportedElement }
~~~

`PkixEvidence` corresponds to the "Evidence description" referred to in {{sec-info-model}}.
It is composed of a version number and a sequence of reported elements.
For compliance with this specification, `PkixEvidence.version` MUST be `1`.
Future specifications which make compatibility-breaking changes to `PkixEvidence` MUST increment the version number.

The `content-type` signed attribute required by {{sec-cms-attributes}} places `id-ct-pkixEvidence` under the
AK signature. This identifies the signed data as PKIX Evidence and prevents
a signature produced under this specification from being reinterpreted as a signature over
another kind of content, or vice versa.

## CMS SignedData Profile {#sec-cms-profile}

This section provides a profile of CMS in which to carry `PkixEvidence`. The intention is to allow Attesters and Verifiers
operating within constrained environments to implement only the small subset of CMS described here. It is an explicit design goal
that Attesters and Verifiers do not require a full-featured CMS library. Attesters MUST NOT use any CMS features that are
not explicitly allowed by this CMS profile. Unless a profile of this specification specifies different handling, Verifiers MUST reject
Evidence that does not conform to this CMS profile (see {{sec-verif-proc}}).

Evidence is a CMS `ContentInfo` structure that encapsulates a `SignedData`, which in turn encapsulates
the `PkixEvidence` content type defined in {{sec-cms-content}}. The encoding is specified in {{sec-encoding}}.

The Evidence protection is summarized in {{fig-cms-structure}} (see {{RFC5652}} for the full syntax).

~~~
ContentInfo {
  contentType          id-signedData, -- (1.2.840.113549.1.7.2)
  content              SignedData
}

SignedData {
  version              CMSVersion, -- always set to 3
  digestAlgorithms     DigestAlgorithmIdentifiers, -- Of the SignerInfo
  encapContentInfo     EncapsulatedContentInfo,
  certificates         CertificateSet, -- AK cert. and path
  crls                 RevocationInfoChoices, -- MUST be absent
  signerInfos          SET OF SignerInfo -- Exactly one
}

SignerInfo {
  version              CMSVersion, -- 1 or 3, depending on sid
  sid                  SignerIdentifier,
  digestAlgorithm      DigestAlgorithmIdentifier,
  signedAttrs          SignedAttributes, -- Required
  signatureAlgorithm   SignatureAlgorithmIdentifier,
  signature            SignatureValue,
  unsignedAttrs        UnsignedAttributes -- Optional
}

EncapsulatedContentInfo {
  eContentType         id-ct-pkixEvidence,
  eContent             OCTET STRING -- Contains PkixEvidence
}
~~~
{: #fig-cms-structure title="Structure of CMS-Protected Evidence"}

The following restrictions apply to the `ContentInfo`:

* `contentType` MUST be `id-signedData` (1.2.840.113549.1.7.2).

* `content` MUST contain a `SignedData`.

The following restrictions apply to the `SignedData`:

* `version` MUST be 3. This follows from `eContentType` being a value other than `id-data`.

* `digestAlgorithms` MUST contain the digest algorithm of the `SignerInfo`, and SHOULD NOT contain any other algorithm.

* `encapContentInfo.eContentType` MUST be `id-ct-pkixEvidence`. `encapContentInfo.eContent` MUST be present and
  MUST contain exactly one DER-encoded `PkixEvidence`.

* `certificates`, when present, MUST use only the `certificate` alternative of `CertificateChoices`. The
  `extendedCertificate`, `v1AttrCert`, `v2AttrCert` and `other` alternatives MUST NOT be used.
  See {{sec-cms-certificates}}.

* `crls` MUST be absent. Verifiers obtain revocation information according to their own validation policy.

* `signerInfos` MUST contain exactly one `SignerInfo`, which is the signature by the AK of the
  Attester. See {{sec-cms-multiple-signers}} for the handling of multiple `SignerInfo` values by Verifiers.

The `eContent` field MUST be encoded as specified in {{RFC5652}}, that is, as an OCTET STRING containing the DER-encoded `PkixEvidence`.
The PKCS #7 compatible encoding discussed in Section 5.2.1 of {{RFC5652}} MUST NOT be generated. Verifiers MUST NOT apply the
fallback decoding described there.

Within the `SignerInfo`:

* `version` MUST be 1 when `sid` uses `issuerAndSerialNumber` and MUST be 3 when `sid` uses `subjectKeyIdentifier`.

* `sid` identifies the AK as described in {{sec-cms-certificates}}.

* `signedAttrs` MUST be present, and MUST be as described in {{sec-cms-attributes}}.

* `unsignedAttrs`, if present, MUST contain only countersignature attributes, as described in {{sec-cms-countersignatures}}.

### Signer Identification and Certificates {#sec-cms-certificates}

When the AK is certified by an X.509 certificate, `sid` MUST identify that AK certificate,
using either `issuerAndSerialNumber` or `subjectKeyIdentifier`, and that AK certificate MUST be included
in `SignedData.certificates`. The AK certificate is subject to the constraints in {{sec-ak-chain}}.

`SignedData.certificates` MAY also include intermediate CA certificates needed to build a
certification path, as well as the certificates of countersigners. It is not required to include Trust Anchors,
and including a certificate never establishes it as a Trust Anchor. Order is not significant.

In environments where X.509 certificates are not used, `sid` MUST use the `subjectKeyIdentifier` alternative,
and `SignedData.certificates` MAY be absent. The key identifier is not constrained to specific details.
It is an identifier that is shared between the Attester and the Verifier to establish which public key
should be used to verify the signature.

### Signed Attributes {#sec-cms-attributes}

The `SignerInfo.signedAttrs` MUST contain:

* Exactly one `content-type` attribute {{RFC5652}}, whose value is `id-ct-pkixEvidence`.

* Exactly one `message-digest` attribute {{RFC5652}}.

When `sid` identifies a certificate, `signedAttrs` SHOULD contain exactly one `signing-certificate-v2`
attribute {{RFC5035}}, whose first `ESSCertIDv2` identifies the AK certificate. This places the
identity of the signer under the signature.

`signedAttrs` MUST NOT contain a `signing-time` attribute. The time of Evidence generation is conveyed in the `timestamp` Claim of the transaction element (see {{sec-timestamp}}).

Attesters SHOULD NOT include any other signed attributes. Verifiers MAY ignore signed attributes that they do not recognize or MAY reject as malformed.

### Multiple Signers {#sec-cms-multiple-signers}

Attesters conformant to this profile MUST NOT produce Evidence containing more than one `SignerInfo`.
Parties other than the Attester that wish to add a signature to Evidence countersign instead, as described in {{sec-cms-countersignatures}}.

Verifiers MAY accept Evidence containing multiple `SignerInfo` values where the semantics are defined elsewhere. Examples of such semantics are
whether all signatures or any one of them need to verify, how signers are matched by distinguished name, and the use of cross-binding
signed attributes such as the one defined in {{RFC5752}}. Otherwise, Verifiers MUST reject Evidence containing more than one `SignerInfo`.

### Countersignatures {#sec-cms-countersignatures}

A party other than the Attester, for example a third-party Endorser, MAY
countersign a `SignerInfo` by adding a `countersignature` attribute (Section 11.4 of {{RFC5652}}) to that `SignerInfo`'s
`unsignedAttrs`. A countersignature signs the `signature` value of the `SignerInfo` it is attached to, and therefore
endorses that AK signature, rather than the Evidence directly.

Countersigners are not Attesters. They are Endorsers. Other than allowing for their inclusion, this specification does not specify the processing rules for countersignatures.
Implementations or specifications that make use of countersignatures SHOULD include a signed attribute within the countersignature's
`SignerInfo` that allows the Verifier to establish the type of countersignature and therefore the processing rules to apply.

Verifiers that do not implement countersignatures MUST ignore `unsignedAttrs`.

Since `unsignedAttrs` are not covered by the AK signature, the removal of a countersignature cannot be detected.

An intended use case for countersignatures is for HSMs within a cluster to assert that they contain the same key stored under the same properties. Another intended use case is for adding countersignatures by auditing infrastructure, or to add additional Endorsement information such as external Endorsements of the HSM's certification status. HSM vendors MAY add proprietary attributes to the countersignature SignerInfo to indicate a clustering relationship or carry additional Endorsement information, which a Verifier MAY ignore.

## Elements and Claims {#sec-elements-claims}

As described in {{sec-info-model}}, the `PkixEvidence` is a collection of elements. Each element
is associated with a type that defines its class. The element types are represented by OIDs. The following ASN.1 fragment defines the structures associated with elements:

~~~ asn.1
ReportedElement ::= SEQUENCE {
    elementType         OBJECT IDENTIFIER,
    claims             SEQUENCE SIZE (1..MAX) OF ReportedClaim
}

id-evidence-element             OBJECT IDENTIFIER ::=
    { id-evidence 0 }
id-evidence-element-transaction OBJECT IDENTIFIER ::=
    { id-evidence-element 0 }
id-evidence-element-platform    OBJECT IDENTIFIER ::=
    { id-evidence-element 1 }
id-evidence-element-key         OBJECT IDENTIFIER ::=
    { id-evidence-element 2 }
~~~

The Claim types are also represented by OIDs. The
following ASN.1 fragment defines the structures associated with Claims:

~~~ asn.1
CLAIM ::= CLASS {
    &id       OBJECT IDENTIFIER UNIQUE,
    &Type
} WITH SYNTAX {
    ID &id
    WITH TYPE &Type
}

ReportedClaim ::= SEQUENCE {
    claimType  CLAIM.&id ({ClaimSet}),
    value      CLAIM.&Type ({ClaimSet}{@claimType})
}

ClaimSet CLAIM ::= {
    -- claim definitions from this specification,
    ...
}
~~~

The `ClaimSet` object set in the complete ASN.1 module is extensible. This allows future or proprietary Claim types to be encoded without changing the `ReportedClaim` syntax. The handling of unrecognized Claim types by a Verifier is described in {{sec-info-model}}. Every reported Claim contains a value.

Each Claim type MUST be associated with a single element type (see {{sec-info-model}}). Therefore, it is encouraged
to define Claim types grouped with their respective element type.

The nature of a Claim value is dictated by the Claim type. When a Claim type is defined, the
definition must include the type of the value, its semantics and interpretation.

The following ASN.1 fragment illustrates how a Claim is associated with a type, in this case the
OID `id-evidence-claim-transaction-nonce` and the expected data format (OCTET STRING).

~~~ asn.1
id-evidence-claim-transaction-nonce     OBJECT IDENTIFIER ::=
    { id-evidence-claim-transaction 0 }

claim-transaction-nonce CLAIM ::= {
  ID id-evidence-claim-transaction-nonce
  WITH TYPE OCTET STRING
}
~~~

The remainder of this section describes the element types and their associated Claims.


## Platform Element

A platform element reports information about the device where the Evidence is generated and is
composed of a collection of Claims that are global to the Target Environment.
It is associated with the type identifier `id-evidence-element-platform`.

A platform element, if provided, MUST be included only once within the generated Evidence. If a
Verifier encounters multiple elements of type `id-evidence-element-platform`, it MUST
reject the Evidence as malformed.

{{tab-platform-claims}} lists the Claims for a platform element (platform Claims) defined
within this specification. In cases where the Claim is borrowed from another specification,
the "Reference" column refers to the specification where the semantics
for the Claim value can be found.

| Claim Type      | Reference      | Multiple? | OID                                      |
| ---             | ---            | ---       | ---                                      |
| vendor          | {{&SELF}}      | No        | id-evidence-claim-platform-vendor        |
| oemid           | {{RFC9711}}    | No        | id-evidence-claim-platform-oemid         |
| hwmodel         | {{RFC9711}}    | No        | id-evidence-claim-platform-hwmodel       |
| hwversion       | {{RFC9711}}    | No        | id-evidence-claim-platform-hwversion     |
| hwserial        | {{&SELF}}      | No        | id-evidence-claim-platform-hwserial      |
| swname          | {{RFC9711}}    | No        | id-evidence-claim-platform-swname        |
| swversion       | {{RFC9711}}    | No        | id-evidence-claim-platform-swversion     |
| dbgstat         | {{RFC9711}}    | No        | id-evidence-claim-platform-dbgstat       |
| uptime          | {{RFC9711}}    | No        | id-evidence-claim-platform-uptime        |
| bootcount       | {{RFC9711}}    | No        | id-evidence-claim-platform-bootcount     |
| fipsboot        | {{ISO19790}}   | No        | id-evidence-claim-platform-fipsboot      |
| fipsver         | {{FIPS140-3}}  | No        | id-evidence-claim-platform-fipsver       |
| fipslevel       | {{ISO19790}}   | No        | id-evidence-claim-platform-fipslevel     |
| fipsmodule      | {{SP800-140B}} | No        | id-evidence-claim-platform-fipsmodule    |
| ccmoduleid      | {{&SELF}}      | No        | id-evidence-claim-platform-ccmoduleid    |
| ccboot          | {{&SELF}}      | No        | id-evidence-claim-platform-ccboot        |
| ccscheme        | {{CC2022P1}}   | No        | id-evidence-claim-platform-ccscheme      |
| ccrequirement   | {{CC2022P1}}   | No        | id-evidence-claim-platform-ccrequirement |
| cceallevel      | {{CC2022P5}}   | No        | id-evidence-claim-platform-cceallevel    |
{: #tab-platform-claims title="Platform Claims"}

Each Claim listed in {{tab-platform-claims}} is described in the following sections.

### vendor

A human-readable string that reports the name of the device's manufacturer. This field is for informational
purposes only and should not be used in any automated mechanism to compare the Evidence. For the purposes of comparison,
the Claims `oemid` and `hwmodel` should be used.

If the device is submitted to FIPS validation, this string should correspond to the vendor field of the submission.

### oemid, hwmodel, hwversion, swname, swversion, dbgstat, uptime, bootcount

The semantics of these Claims are defined in {{RFC9711}} and are reused in this specification for interoperability.
Their ASN.1 encoding is defined in this specification. Short
descriptions are offered for each to ease the reading of this specification. In case of conflict between the
description offered here and the semantics defined in {{RFC9711}}, the latter prevail.

The Claim `oemid` uniquely identifies the Original Equipment Manufacturer (OEM) of the HSM. This is a
sequence of bytes and is not meant to be a human-readable string.

The Claim `hwmodel` differentiates models, products, and variants manufactured by a particular OEM. A model
must be unique within a given `oemid`. This is a sequence of bytes and is not meant to be a human-readable string.

The Claim `hwversion` is a text string reporting the version of the hardware. This Claim must be
interpreted along with the Claim `hwmodel`.

The Claim `swname` is a text string reporting the name of the firmware running on the platform.

The Claim `swversion` differentiates between the various revisions of a firmware offered for the platform. This
is a string that is expected to be human-readable.

The Claim `dbgstat` refers to the state of the debug facilities offered by the HSM. This is an integer
value describing the current state as described in {{RFC9711}}.

The Claim `uptime` reports the number of seconds that have elapsed since the HSM was last booted.

The Claim `bootcount` reports the number of times the HSM was booted.

### hwserial

A human-readable string that reports the serial number of the hardware module. This serial number often matches the number engraved
on the case or on an applied sticker.

### fipsboot, fipsver, fipslevel and fipsmodule

FIPS 140-3 Cryptographic Module Validation Program (CMVP) validation places stringent requirements on the mode of operation of the device and the cryptography offered by the module,
including restricting cryptographic services to approved (or explicitly allowed) security functions, certain requirements on entropy sources, and extensive start-up self-tests.
FIPS 140-3 offers compliance levels 1 through 4 with increasingly strict requirements. Many HSMs include a configuration setting that allows
the device to be taken out of FIPS mode and thus enable additional functionality or performance, and some offer configuration settings to change between compliance levels.

{{FIPS140-3}} adopts the requirements of {{ISO19790}} (2012 edition). In this specification, "FIPS mode" refers to the "approved mode of operation" and "compliance level"
refers to the "security level", both as defined in {{ISO19790}}. Guidance on how a module indicates that it is operating in the approved mode is provided in {{FIPS140-3-IG}}.
The module name and overall security level of a validated module are documented in its Security Policy, whose content is specified in {{SP800-140B}}.

The boolean Claim `fipsboot` indicates whether the device is currently operating in FIPS mode. When the Claim value is "true", the HSM is running in compliance with the
FIPS 140 restrictions. If the value of this Claim is "false", then the HSM is not
restricted to the behavior limited by compliance.

A `fipsboot` value of "true" indicates that the module is in an approved mode of operation as described in its Security Policy.
It is not, by itself, the per-service indicator required by {{ISO19790}} section 7.2.4.2. As clarified in {{FIPS140-3-IG}} IG 2.4.C,
a module-level indicator satisfies that requirement only when the module, in that mode, prevents the use of any non-approved service.

The textual Claim `fipsver` indicates the version of the FIPS CMVP specification with which the device's operational mode is compliant. At the time of writing, the string "FIPS 140-3" SHOULD be used. Devices operating under the legacy {{FIPS140-2}} specification MAY report "FIPS 140-2".

The integer Claim `fipslevel` indicates the overall compliance level to which the device is currently operating and MUST only be 1, 2, 3, or 4. The `fipslevel` Claim has no meaning if `fipsboot` is absent or "false".

The Claim `fipsmodule` is a textual field used to represent the name of the module that was submitted to CMVP for validation. The information derived by combining this Claim with the vendor name shall
be sufficient to find the associated records in the CMVP database.

The FIPS status information found in Evidence indicates only the mode of operation of the device and is not authoritative for its validation status.
The validation status is available in the NIST CMVP database of validated modules {{CMVP}} or by contacting the device vendor.
As an example, some devices may have the option to enable FIPS mode in configuration even if the vendor has not submitted this model for validation. As another example,
a device may be running in a mode consistent with FIPS Level 3 but the device was only validated at Level 2.
A Verifier wishing to know the validation status of the device MUST couple the device state information contained in the Evidence with a valid FIPS CMVP certificate for the device.

### ccmoduleid, ccboot, ccscheme, ccrequirement and cceallevel

Common Criteria certification schemes place stringent requirements on the mode of operation of the device and the cryptography offered by the module,
including only enabling a restricted set of algorithms, key sizes and modes (e.g., only the algorithms listed in the Security Target of the device),
certain requirements on entropy sources, and extensive start-up self-tests. Common Criteria offers Evaluation Assurance Levels (EAL) from EAL1 to EAL7,
with increasingly strict requirements, optionally augmented with additional assurance components (see {{CC2022P5}}). This specification
signals augmentation with a trailing "+" sign, following common industry practice.
Many HSMs include a configuration setting that allows the device to be taken out of its certified mode and thus enable additional functionality
or performance, and some offer configuration settings to change between compliance levels.

In this section, the evaluation, validation or certification scheme is referred to simply as the "certification scheme", and the evaluation,
validation or certification of a module is referred to simply as its "certification".

The Claim `ccmoduleid` is a textual field used to represent the name of the module that was submitted to the certification scheme for certification.
The information derived by combining this Claim with the vendor name shall be sufficient to manually find the associated records in the certification databases.

The boolean Claim `ccboot` indicates whether the device was booted in, and has been continuously operating in, the Common Criteria certified mode.
Among other restrictions, this means that only the restricted algorithm set is available. When the Claim value is "true", the HSM has been running in
compliance with the claimed restrictions since its last boot. If the value of this Claim is "false", then the HSM is not restricted to
the behavior limited by Common Criteria compliance. In that case, the Claims `ccscheme`, `ccrequirement` and `cceallevel` have no meaning and SHOULD be omitted.

The textual Claim `ccscheme` indicates the name and the version of the certification scheme specification with which the device's operational mode is compliant.
At the time of writing, the strings "ISO15408 v3.1r5", "ISO15408:2022", "ISO15408:2026", "CCRA v3.1r5", "CCRA:2022" and "EUCC" are defined, but any other scheme
can be named if the intended Verifier has knowledge about it.

The textual Claim `ccrequirement` indicates the name and the version of the requirements with which the device's operational mode is compliant. For the Common Criteria
schemes, a particular Protection Profile or a proprietary Security Target is the requirement to be satisfied. At the time of writing, when the value of `ccscheme`
begins with "ISO15408", "CCRA" or "EUCC", the values "EN 419 221-5:2018", "EN 419 241-2:2019" and "SecurityTarget:STversion" (where "STversion" is replaced with the exact version of the Security Target
of the device) are defined, but any other requirement, specification or standard can be named if the intended Verifier has knowledge about it.

The textual Claim `cceallevel` indicates the assurance level of the certification under which the device is currently operating. When the value of `ccscheme`
begins with "ISO15408", "CCRA" or "EUCC", `cceallevel` describes the Evaluation Assurance Level achieved (see {{CC2022P5}}) and MUST use the following syntax, expressed in Extended Backus-Naur Form (EBNF):

~~~
EAL_desc        = "EAL", Level, [ "+", SAR, { ",", SAR } ] ;
Level           = "1" | "2" | "3" | "4" | "5" | "6" | "7" ;
SAR             = Class_Code, "_", Family_Code, ".", Component_Level ;
Class_Code      = 3 * Upper ;
Family_Code     = 3 * Upper ;
Component_Level = Digit, { Digit } ;
Upper           = ? an uppercase letter from "A" to "Z" ? ;
Digit           = "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" ;
~~~

Valid examples are "EAL1", "EAL4+AVA_VAN.5" and "EAL4+AVA_VAN.5,ALC_FLR.3".


## Key Element

A key element is associated with the type `id-evidence-element-key`. Each instance of a
key element represents a different addressable key found in the Target Environment. There can
be multiple key elements found in Evidence, but each reported key element MUST
describe a different key observed from the Target Environment. Two key elements may represent the same underlying cryptographic key
(keys with the exact same value) but they must be different portions of the Target Environment.

A key element is composed of a collection of Claims relating to the cryptographic key. At
minimum, a key element MUST report the Claim `identifier` to uniquely identify this cryptographic
key from any others found in the same Target Environment.

A Verifier that detects Evidence with multiple key elements referring to the
same addressable key MUST reject the Evidence.

{{tab-key-claims}} lists the Claims for a key element defined
within this specification. The "Reference" column refers to the specification where the semantics
for the Claim can be found.

| Claim Type        | Reference   | Multiple? | OID                                     |
| ---               | ---         | ---       | ---                                     |
| identifier        | {{&SELF}}   | Yes       | id-evidence-claim-key-identifier        |
| spki              | {{&SELF}}   | No        | id-evidence-claim-key-spki              |
| extractable       | {{PKCS11}}  | No        | id-evidence-claim-key-extractable       |
| sensitive         | {{PKCS11}}  | No        | id-evidence-claim-key-sensitive         |
| never-extractable | {{PKCS11}}  | No        | id-evidence-claim-key-never-extractable |
| local             | {{PKCS11}}  | No        | id-evidence-claim-key-local             |
| device-bound      | {{&SELF}}   | No        | id-evidence-claim-key-device-bound      |
| expiry            | {{&SELF}}   | No        | id-evidence-claim-key-expiry            |
| purpose           | {{&SELF}}   | No        | id-evidence-claim-key-purpose           |
{: #tab-key-claims title="Key Claims"}

An AK might be visible to a client of the device and be reported along with other cryptographic keys. Therefore,
it is acceptable to include a key element providing Claims about an AK like any other cryptographic key. An
implementation MAY refuse to generate Evidence that contains a key element describing an AK.

### identifier

A human-readable string that uniquely identifies the cryptographic key. This value often contains
a UUID but could also have a numeric value expressed as text or any other textual description.

This Claim MAY be repeated as some environments have more than one way to refer to a
cryptographic key.

### spki

The value of this Claim is the SubjectPublicKeyInfo (see {{RFC5280}}) associated with the cryptographic key.

### extractable, sensitive, never-extractable, local

These Claims are defined as key attributes in {{PKCS11}} and reused in this specification for interoperability. Short
descriptions are offered for each to ease the reading of this specification. In case of conflict between the
description offered here and the one in {{PKCS11}}, the definition offered in the latter shall prevail.

The Claim `extractable` indicates that the key can be exported from the HSM. It corresponds directly to the attribute CKA_EXTRACTABLE
found in PKCS #11.

The Claim `sensitive` indicates that the value of the key cannot leave the HSM in plaintext. It corresponds directly to the attribute CKA_SENSITIVE
found in PKCS #11.

The Claim `never-extractable` indicates whether the key has never been extractable from the HSM throughout the life of the key. It corresponds
directly to the attribute CKA_NEVER_EXTRACTABLE found in PKCS #11.

The Claim `local` indicates whether the key was generated locally or imported. It corresponds directly to the attribute CKA_LOCAL
found in PKCS #11.

### device-bound

The boolean Claim `device-bound` indicates whether the key is unique to the device on which it is hosted. When the Claim value is "true", the device asserts that:

* The key was generated on the device.

* The key has never been exported from the device, in any form.

* The device offers no means to export the key in the future. This includes, but is not limited to, export in plaintext, export wrapped by another key,
  backup, cloning, and migration to another device.

The assertion applies to every means by which the key could leave the device, whether or not this specification
defines a Claim for it. In particular, a device that reports `device-bound` as "true" asserts that none of the following
can reveal the key or let it be reconstructed outside the device:

* Vendor-specific or proprietary mechanisms, including mechanisms not defined by PKCS #11 or any other standard API.

* Splitting the key into shares or components (for example, M-of-N secret sharing), even if no single share reveals the key.

* Administrative, maintenance, recovery or manufacturer interfaces, including interfaces available only to the vendor.

* Debug interfaces, diagnostic modes, firmware updates or changes to the device's configuration or operating mode.

* Exporting any value from which the key can be derived or recomputed outside the device.

A device that cannot make this assertion for all export mechanisms, including those it may enable in the future, MUST NOT report
`device-bound` as "true".

When the value of this Claim is "false", the device makes no such assertion. A value of "false" does not by itself indicate that the key is extractable or
was imported.

A key for which `device-bound` is "true" can be understood as having attributes that the key Claims `local`, `extractable` and `never-extractable` express individually
with the values "true", "false" and "true" respectively, but with the additional guarantee that no configuration change or future operation can make the key
leave the device. If a key element reports `device-bound` as "true" along with any of the Claims `local`, `extractable` or `never-extractable` with a contradicting value,
a Verifier MUST reject the Evidence as malformed.

### expiry

Reports a time after which the key is not to be used. The device MAY enforce this policy based on its internal clock.

Note that security considerations should be taken relating to HSMs and their internal clocks. See {{sec-cons-hsm-timestamps}}.

### purpose

Reports the key purposes, also referred to as key capabilities, associated with the key. Since multiple purposes can be associated with a single key,
the value of this Claim is a list of purposes, each reported as an OID.

The value of this Claim is the DER encoding of the following structure:

~~~ asn.1

claim-key-purpose CLAIM ::= {
  ID id-evidence-claim-key-purpose
  WITH TYPE KeyPurposes
}

KeyPurposes ::= SEQUENCE OF OBJECT IDENTIFIER

~~~

{{tab-key-purposes}} describes the key purposes defined in this specification. The key purposes offered are based on key
attributes provided by PKCS #11. Each purpose is assigned an OID.

| Capability       | PKCS #11            | OID                                       |
| ---              | ---                | ---                                       |
| encrypt          | CKA_ENCRYPT        | id-evidence-key-capability-encrypt        |
| decrypt          | CKA_DECRYPT        | id-evidence-key-capability-decrypt        |
| wrap             | CKA_WRAP           | id-evidence-key-capability-wrap           |
| unwrap           | CKA_UNWRAP         | id-evidence-key-capability-unwrap         |
| sign             | CKA_SIGN           | id-evidence-key-capability-sign           |
| sign-recover     | CKA_SIGN_RECOVER   | id-evidence-key-capability-sign-recover   |
| verify           | CKA_VERIFY         | id-evidence-key-capability-verify         |
| verify-recover   | CKA_VERIFY_RECOVER | id-evidence-key-capability-verify-recover |
| derive           | CKA_DERIVE         | id-evidence-key-capability-derive         |
| decapsulate      | CKA_DECAPSULATE    | id-evidence-key-capability-decapsulate    |
| encapsulate      | CKA_ENCAPSULATE    | id-evidence-key-capability-encapsulate    |
{: #tab-key-purposes title="Key Purposes"}

The use of an OID to report a purpose allows third parties to extend this list to support
implementations that have other key purposes.

## Transaction Element

A transaction element is associated with the type `id-evidence-element-transaction`. This is
an abstract element and does not relate to any state found in the Target Environment. Instead, it
groups together Claims that relate to the generation of the Evidence.

For example, a nonce supplied for the generation of Evidence is not related to any portion of the Target Environment.
The transaction element is used to gather such values into Claims.

A transaction element, if provided, MUST be included only once within the reported elements. If a
Verifier detects multiple elements of type `id-evidence-element-transaction`, it MUST
reject the Evidence.

{{tab-transaction-claims}} lists the Claims for a transaction element defined
within this specification. The "Reference" column refers to the specification where the semantics
for the Claim value can be found.


| Claim Type      | Reference     | Multiple? | OID                                      |
| ---             | ---           | ---       | ---                                      |
| nonce           | {{RFC9711}}   | No        | id-evidence-claim-transaction-nonce      |
| timestamp       | {{RFC9711}}   | No        | id-evidence-claim-transaction-timestamp  |
{: #tab-transaction-claims title="Transaction Claims"}

### nonce {#sec-nonce}

The Claim `nonce` is used to establish the freshness of the generated Evidence (see Section 10.2 of {{RFC9334}}). The nonce is supplied
to the Attester from outside, possibly through a Presenter. This specification does not constrain which entity generates the nonce. In the
RATS Architecture {{RFC9334}}, the nonce is typically generated by the Verifier. Depending on the deployment, it can also be generated by
another entity, such as the Relying Party. If a nonce is supplied, the Attester MUST include it unchanged in the generated Evidence.

This Claim is similar to the `eat_nonce` Claim as defined in {{RFC9711}}. According to that specification, this Claim may be specified multiple times with
different values. However, within the scope of this specification, the `nonce` value can be specified only once within a transaction.

### timestamp {#sec-timestamp}

The time at which the Evidence was generated, according to the internal system clock of the Attesting Environment. This is similar to the
`iat` Claim in {{RFC9711}}.

Note that security considerations should be taken relating to the evaluation of timestamps generated by HSMs. See {{sec-cons-hsm-timestamps}}.

## Additional Element and Claim Types {#sec-additional-claim-types}

It is expected that HSM vendors will register additional element and Claim types by assigning OIDs from their own proprietary OID arcs to hold data describing additional proprietary key properties.

When new element and Claim types are used, documentation similar to the one produced in this specification SHOULD be distributed to
explain the semantics of the Claims and whether a Claim can appear more than once in an element.

See {{sec-req-verification}} and {{sec-cons-verifier}} for handling of unrecognized custom types.

## Encoding {#sec-encoding}

The Evidence `ContentInfo`, including the `PkixEvidence` carried within it, MUST be DER encoded {{X690}}.

If a textual representation is required, then the DER encoding MAY be subsequently encoded into Standard Base64 as defined in {{RFC4648}}.

PEM-like representations are also allowed where a MIME-compliant Base64 transformation of the DER encoding is used, provided that the
header label is "EVIDENCE". For example:

~~~
-----BEGIN EVIDENCE-----
(...)
-----END EVIDENCE-----
~~~

# Processing

This section deals with the exchanges between the Presenter, the Attester and the Verifier during the request, generation and consumption
of Evidence as defined in this specification. The architecture as shown in {{fig-presenter}} should be used as a reference for this section.

## Initiation from Presenter

The Presenter assembles a request to initiate the generation of Evidence by the Attester. This request selects the elements and the Claims that
are to be included in the generated Evidence.

Ultimately, the generated Evidence is consumed by the Verifier. Therefore, a certain level of coordination is required between the Presenter and
the Verifier so that the generated Evidence includes the necessary information for the specific purpose.

If a nonce is used (see {{sec-nonce}}), it needs to be available to the Presenter prior to making the request. It is possible to devise
schemes where a Presenter and a Verifier agree to use a centrally distributed value as nonce, such as an epoch ID (see Section 10.3 of {{RFC9334}}).
This alleviates the need to transmit the nonce between the two parties prior to the generation of the Evidence.

Finally, in the case where an Attester has multiple AKs, the Presenter needs to select the AK that is required by the
Verifier.

## Generation of Evidence

Upon receiving a request, the Attesting Environment verifies the validity of the request. This specification RECOMMENDS that:

* An Attesting Environment fails a request if it contains an unrecognized element. This is to ensure that all the semantics expected
by the Presenter are fully understood by the Attesting Environment.

* An Attesting Environment ignores unrecognized Claim types for a specific element. In this situation, the Attesting Environment
is expected not to include the Claim as part of the response. This guidance is intended to increase the likelihood of interoperability between
tools of different vendors.

* An Attesting Environment includes in the generated Evidence only the elements and Claims that were
specified as part of the request. This is to give control to the Presenter as to what information is disclosed by the Attesting Environment.

* An Attesting Environment fails a request if the Presenter does not have the appropriate access rights to the elements or Claims included
in the request.

The Attesting Environment collects the necessary information from the Target Environment and assembles the `PkixEvidence` structure.

During the assembly of `PkixEvidence`, the Attesting Environment MUST include the nonce (if present) provided by the Presenter
in the transaction element using the Claim `claim-transaction-nonce`.

The DER encoding of `PkixEvidence` is placed in `encapContentInfo.eContent` of a `SignedData` with `eContentType` set to
`id-ct-pkixEvidence`. Using the selected AK, the Attesting Environment produces a single `SignerInfo` according to Sections 5.4 and 5.5 of
{{RFC5652}} and the profile in {{sec-cms-profile}}, with a `sid` identifying the AK and the required signed attributes.

Finally, the `SignedData` is wrapped in a `ContentInfo`. When the AK is certified, the Attesting Environment includes
the AK certificate in `SignedData.certificates`, and MAY add intermediate certificates required by the Verifier to ascertain the validity of the provided signature.

## Verification by Presenter {#sec-req-verification}

This section describes the considerations that are relevant when a Presenter receives Evidence from the Attester (the HSM)
prior to distribution.

A Presenter is expected to review the Evidence produced by an Attester for fitness prior to distribution.

A Presenter is expected not to disclose Evidence if it contains information it
cannot parse. This restriction applies to element types and Claim types. This is
to ensure that the information provided by the Attester can be evaluated by the
Presenter.

A Presenter is expected not to disclose Evidence if it contains elements other than the ones that were requested of the Attester. This is to ensure that only the
selected elements are exposed to the Verifier.

A Presenter is expected not to disclose Evidence if it contains an element with a Claim
that was not requested of the Attester. This is to ensure that only the selected
information is disclosed to the Verifier.

Further privacy concerns are discussed in {{sec-cons-privacy}}.


## Verification Procedures {#sec-verif-proc}

This section describes the considerations to be taken by the Verifier when handling Evidence generated under this specification.

The Verifier MUST validate the received `ContentInfo` against the profile in {{sec-cms-profile}}, including DER encoding,
the outer and encapsulated content types, the presence of `eContent`, the permitted certificate choices, the version fields,
and the presence of exactly one `SignerInfo` (but see {{sec-cms-multiple-signers}}). Unless a profile of this specification specifies different handling, Evidence that does not conform to the CMS profile MUST be rejected.

For the `SignerInfo`, the Verifier MUST:

1. Check that `signedAttrs` contains exactly one `content-type` attribute with the value `id-ct-pkixEvidence`,
   and exactly one `message-digest` attribute whose value matches the digest of the `eContent` octets, computed using
   the `SignerInfo`'s `digestAlgorithm`.

2. Obtain the public key of the AK:

   * If `sid` identifies a certificate included in `SignedData.certificates`, use the subject public key of that certificate.
     If a `signing-certificate-v2` attribute is present, the Verifier MUST check it according to {{RFC5035}}.

   * Otherwise, `sid` is a `subjectKeyIdentifier` and the Verifier MUST obtain the corresponding public key, and
     establish trust in it, by some implementation-specific or out-of-band mechanism, such as a Trust Anchor configured
     as a raw public key. If no trusted key can be obtained, the `SignerInfo` fails verification.

3. Verify the signature over the DER-encoded signed attributes, as described in Section 5.6 of {{RFC5652}}.

4. When a certificate is used, ensure that:

   * The certificate contains the `KeyUsage` extension with the `digitalSignature` bit set.

   * The certificate contains the EKU extension that includes the `id-kp-attestationKey` usage.

   * A certification path can be validated from the certificate to a Trust Anchor, using `SignedData.certificates`
     to build the path as needed.

The certificate-based mode remains the preferred form in PKIX deployments because it provides both the public key and an X.509 identity.

The Verifier MUST reject the Evidence if the `SignerInfo` fails verification.

A Verifier that accepts Evidence containing multiple `SignerInfo` values, as permitted by {{sec-cms-multiple-signers}},
processes them according to the specification that defines their semantics.

Countersignatures, if present, are processed according to Verifier policy as described in {{sec-cms-countersignatures}}.

The Verifier MUST then parse `eContent` as exactly one DER-encoded `PkixEvidence` and process the elements and Claims
as described in {{sec-data-model}}.


# ASN.1 Module {#sec-asn1-mod}

The following ASN.1 module imports definitions from {{RFC5912}} and {{RFC6268}}.

~~~ asn.1
{::include-fold Pkix-Key-Attest-2025.asn}
~~~

# IANA Considerations

Please replace "{{&SELF}}" with the RFC number assigned to this document.

For the ASN.1 module found in {{sec-asn1-mod}}, IANA is requested to assign
an object identifier for the module identifier (TBDMOD1) with a
description of "id-mod-pkix-evidence-2025". This should be allocated in the
"SMI Security for PKIX Module Identifier" registry (1.3.6.1.5.5.7.0).

For the ASN.1 module found in {{sec-asn1-mod}}, IANA is requested to assign an
object identifier for the extended key usage `id-kp-attestationKey` (TBDMOD2).
This identifier should be allocated under the PKIX KP arc (1.3.6.1.5.5.7.3)
with the description "EKU for signing Evidence".

IANA is asked to define a new arc under "SMI Security for Mechanism Codes" (1.3.6.1.5.5) with the following
details:

* OID Value: 1.3.6.1.5.5.TBDMOD3

* Name: evidence

* Description: Evidence Encoding for Hardware Security Modules

* Reference: {{&SELF}}

IANA is requested to assign an object identifier for the content type `id-ct-pkixEvidence` (TBD)
in the "SMI Security for S/MIME CMS Content Type" registry (1.2.840.113549.1.9.16.1) with the following details:

* Decimal: TBD

* Description: id-ct-pkixEvidence

* Prototyping value: prototype implementations may use `1.3.6.1.4.1.32473.100.9998`, which is on the documentation arc reserved in {{RFC5612}}.

* Reference: {{&SELF}}

# Security Considerations

## Policies relating to Verifier and Relying Party {#sec-cons-verifier}

The generation of Evidence by an HSM is to provide sufficient information to
a Verifier and, ultimately, a Relying Party to appraise the Attester (the HSM) and make
decisions based on this appraisal.

The Appraisal Policy for Evidence associated with the Verifier influences the generation of the Attestation
Results. Those results, in turn, are consumed by the Relying Party to make decisions about
the HSM, which might be based on a set of rules and policies. Therefore, the interpretation of
the provided Evidence may greatly influence the outcome of some decisions.

A Verifier MAY reject Evidence if it lacks the Claims required per the Verifier's
Appraisal Policy for Evidence. For example, if a Relying Party mandates a FIPS 140 validated device,
the Verifier SHOULD reject Evidence lacking sufficient information to verify the device's FIPS 140
validation status.

As described in {{sec-info-model}}, a Verifier by default ignores a Claim with an unrecognized Claim type and
treats it as extraneous information. By ignoring a Claim, the Verifier may accept Evidence
that would be deemed malformed by a Verifier with different policies. However, this approach
fosters a higher likelihood of achieving interoperability.

## Simple to Implement {#sec-cons-simple}

The nature of attestation requires the Attesting Environment to be implemented in an extremely
privileged position within the HSM so that it can collect the required measurements such as
hardware registers and the user keys. For many HSM architectures, this will
place the Attesting Environment inside the "security kernel" and potentially subject to FIPS 140-3
or Common Criteria validation and change control. For both security and compliance reasons,
there is an incentive for the generation and parsing logic to be simple and easy to implement
correctly. Additionally, when the data formats contained in this specification are parsed
within an HSM boundary -- that would be parsing Evidence
produced by a different HSM -- implementers SHOULD opt for simple logic that rejects any
data that does not match the expected format, instead of attempting to be flexible.

In particular, the Attesting Environment SHOULD generate Evidence anew for each request. When a nonce is supplied, at least the signature
is necessarily produced for that request because it covers the nonce. The Attesting Environment MUST generate Evidence
only from information and measurements that are directly observable by it.

The CMS profile in {{sec-cms-profile}} is deliberately narrow so that Attesters can implement
the minimal subset of CMS that they require, without the need for a general-purpose CMS library,
while Verifiers outside of an HSM boundary can use existing CMS implementations. CMS structures
that fall outside this profile are rejected as described in {{sec-verif-proc}}.

## Drift from CMS

The deliberately narrow and static CMS profile does present a security risk in that it will not allow for future security updates to CMS that fix vulnerabilities identified in the CMS specification. This is a deliberate choice that prioritizes interoperability over this aspect of security. The use case that motivates this decision is when a key is exported from one HSM to another and the exporting HSM requires attestation of the key-wrapping-key that it is exporting for. Consider a situation where an HSM is reaching end-of-life and production keys need to be extracted from it. If this HSM is not able to parse the Evidence of the newer HSM for which it is exporting, then the keys will become locked into that hardware, presenting an unacceptable risk to availability of those keys.

Implementations are free to add new security-enhancing CMS features provided that they are backwards-compatible in the sense that they will be ignored by a legacy Verifier.

## Cross-Protocol Attacks {#sec-cons-cross-protocol}

One of the primary purposes of an AK is to be a key that will only be used to sign Evidence and will never sign arbitrary content that could be made to look like Evidence. This is asserted by the CA via the `id-kp-attestationKey` EKU in the AK certificate.

Therefore, when the AK is carried in a certificate, Verifiers MUST check for this EKU as described in {{sec-verif-proc}}. Additionally, an AK carrying this EKU that also signs
arbitrary CMS `SignedData` is a security risk and should be flagged as a vulnerability to the operator or device manufacturer.

## Privacy and Evidence Encryption {#sec-cons-privacy}

Some HSMs have the capacity of supporting cryptographic keys controlled by separate entities referred to as "tenants", and when the HSM is used in that mode
it is referred to as a multi-tenant configuration.

For example, an enterprise-grade HSM in a large multi-tenant cloud service could host TLS keys fronting multiple unrelated web domains. Providing Evidence for
Claims of any one of the keys would involve a Presenter that could potentially access any of the hosted keys.
In such a case, privacy violations could occur if the Presenter was to disclose information that does not relate to the user key in question.

Implementers SHOULD avoid over-disclosure of information by authenticating and authorizing the Presenter and by including only
keys and portions of the Target Environment that this entity is authorized to access.

A Presenter SHOULD review Evidence before disclosure and SHOULD NOT disclose Evidence containing information that the intended Verifier is not authorized to receive.
This specification does not provide Evidence encryption. Deployments that require confidentiality MUST use an appropriate conveyance protocol or object-security mechanism.

{{I-D.ounsworth-rats-privacy-framework}} presents a framework for identifying points in an Evidence conveyance protocol where designers and implementers need to be conscious of privacy concerns.
For the Evidence mechanism specified in this document, the primary privacy concern has to do with authenticating the Presenter against the HSM's local policies, and only releasing Claims that it is authorized to view.

Additionally, {{I-D.ounsworth-rats-privacy-framework}} calls for object-level Evidence encryption (instead of relying solely on transport encryption), and corresponding validation
of the provided Verifier encryption certificate against local policies. Such a mechanism is out of scope for this specification since it is largely independent of the Evidence
formatting structures defined in this specification. Implementers are welcome to wrap the structures defined here in such an encryption layer either within the HSM or externally to the HSM
at an entity such as the Presenter.

## Authenticating and Authorizing the Presenter {#sec-cons-auth-the-presenter}

The Presenter represents a privileged role because it can learn about the existence of user keys and their protection properties, as well as details of the platform.
It can also decide whether to disclose generated Evidence to a Verifier.

For personal cryptographic tokens it might be appropriate for the local Evidence-generation interface to be unauthenticated. For enterprise and cloud-service grade HSMs,
the entity invoking that interface SHOULD be authenticated using the HSM's native authentication mechanism. The details of this interface are HSM-specific and outside the
scope of this specification.

The HSM MUST enforce its native access controls when generating Evidence. An authenticated application SHOULD be allowed to obtain Evidence only for user keys that it
is authorized to access. An administrative application that obtains Evidence for keys it is not allowed to use MUST have a distinct permission and MUST be limited to keys
for which it has administrative visibility.

## Proof-of-Possession of User Keys

With asymmetric keys within a PKI it is common to require a key holder to prove that they are in control of the private key by using it. This is
called "proof-of-possession (PoP)". This specification intentionally does not provide a mechanism for PoP of user keys and relies on the Presenter, Verifier, and Relying Party
trusting the Attester to correctly report the cryptographic keys that it is holding.

It would be trivial to add a PoP Key Claim that uses the attested user key to sign over, for example, the transaction element. However, this approach leads to undesired consequences, as explained
below.

First, a user key intended for TLS, as an example, should only be used with the TLS protocol. Introducing a signature oracle whereby the TLS user key is used to sign Evidence could lead to cross-protocol attacks.
In this example, an attacker could submit a `nonce` value which is in fact not random but is crafted in such a way as to appear as a valid message in some other protocol context or exploit some other weakness in the signature algorithm.

Second, the Presenter that initiates Evidence generation may have permission to list the relevant user keys but not permission to use them,
as in the case where the Presenter is an administrative UI displaying HSM status information to a system's administrator or auditor.

Requiring the Attesting Environment to use the reported user keys to generate Evidence could, in some architectures, require the Attesting Environment to
resolve complex access control logic and handle complex error conditions, which violates the "simple to implement" design principle outlined in {{sec-cons-simple}}.
More discussion on authenticating the Presenter can be found in {{sec-cons-auth-the-presenter}}.

## Timestamps and HSMs {#sec-cons-hsm-timestamps}

It is common for HSMs to have an inaccurate system clock. Most clocks have a natural drift and must be corrected periodically. HSMs, like any other devices,
are subject to these issues.

There are many situations where HSMs cannot naturally correct their internal system clocks. For example, consider an HSM hosting a Trust Anchor and usually kept offline
and booted up infrequently in a network without a reliable time management service. Another example is a smart card which boots up only when held against a Near Field Communication (NFC) reader.

When a timestamp generated from an HSM is evaluated, the expected behavior of the system clock SHOULD be considered.

More specifically, the timestamp SHOULD NOT be relied on for establishing the freshness of the Evidence generated by an HSM. Instead, Verifiers SHOULD rely on other provisions
such as the `nonce` Claim of the transaction element, introduced in this specification.

Furthermore, the internal system clock of HSMs SHOULD NOT be relied on to enforce expiration policies.

--- back

# Carrying Evidence from a Hardware Root of Trust {#appendix-rot-evidence}

This appendix is non-normative. Many HSMs are measured and booted by a
separate hardware Root of Trust (RoT), such as Caliptra {{Caliptra}}, a
TPM {{TPM2.0}}, or a DICE-based RoT {{DICE.Attest}}. That RoT produces its own
Evidence in its own format, for example an EAT {{RFC9711}}, SPDM signed
measurements {{SPDM}}, or a TPM quote. An Attester that wishes to carry
this third-party Evidence inside the Evidence structure defined in this
document can do so with the existing extension points. It does not need
any change to this specification: the Attester defines its own object
identifier, under an arc it controls or through registration, and
places the RoT Evidence under that OID.

There are two ways to do this: a new Element or a new Claim.
When the RoT Evidence is complex, especially when requiring multiple pieces
of data to be carried, it can be preferable to define a new Element type,
identifier by a new OID, that appears in `reportedElements`
alongside the Transaction, Platform and Key elements and holds the RoT
Evidence as its claims. This suits cases where the RoT Evidence
describes a distinct environment with several claims of its own.
Alternatively, when the RoT Evidence is a single self-contained piece of
data, or when it is tightly coupled to the platform, it can be preferable
to define a new claim within the Platform element, also
identified by a new OID, whose value carries the RoT Evidence. This
suits cases where the RoT Evidence is a single opaque object about the
same platform.

Because the new element or claim sits inside `TbsEvidence`, the HSM's
Attestation Key signature covers it. That signature shows only that the
HSM included the RoT Evidence; the Verifier still needs to verify the
RoT's own signature against a trust anchor for that RoT. The Attester
may also need to bind the two, for example by chaining the`nonce`
down into the RoT Evidence, so that the RoT Evidence cannot be replayed
or paired with a different HSM. Verifiers that do not recognize the new
OID will skip it, as described in Section 4.2, and appraise the
remaining Evidence alone.


# Samples

The samples in this section are split into two groups: in-profile samples, which use only elements, claims, and SignerInfo attrs defined in this specification, and out-of-profile samples which exercise the extension points in this specification by using unregistered elements, claims, and attrs which a compliant and lenient parser should gracefully ignore and successfully parse.

All samples in this section embed their AK and EK certificates within the Evidence and all AK and EK certs chain directly to this CA certificate. All certificates use ML-DSA-44, and all subject public keys being attested are P-256 keys.

ca.crt:

~~~
{::include sampledata/ca.crt}
~~~

## In-Profile Samples

The in-profile samples use only elements, Claims, and CMS SignerInfo attrs defined within this specification. They are:

1. An attestation of a single subject key.
2. An attestation of two subject keys.
3. A countersigned attestation.

### Single Key

Basic Evidence that contains a Platform, Transaction, and Key element.

~~~
{::include sampledata/single_key_attestation.pem}
~~~

### Multi Key

Evidence that contains two Key elements attesting different subject keys.

~~~
{::include sampledata/multi_key_attestation.pem}
~~~

### Countersigned

Evidence that is countersigned by an Endorsement Key (EK).

~~~
{::include sampledata/countersigned_attestation.pem}
~~~

## Out-Of-Profile Samples

The out-of-profile samples use the same base evidence as the single key sample above, but contain additional content which exercises the extension points in this specification and will appear unrecognized to a parser that has not been explicitly made aware of them, and that a compliant lenient parser should gracefully ignore. They are:

1. Contains an unregistered element type.
2. Contains an unregistered claim type within a standard element.
3. Contains an unregistered SignerInfo signed attr.

All unregistered elements, claims, and SignerInfo attrs use OIDs from the IANA OID arc `1.3.6.1.4.1.32473`, which is reserved for examples in RFCs. All unregistered claims carry an OCTET STRING value of `0xDEADBEEF`.

### Unregistered Element

Contains an element identified by the OID `1.3.6.1.4.1.32473.1` which contains a claim identified by the OID `1.3.6.1.4.1.32473.2`. Expected result: should be parsed successfully, ignoring this element, may be rejected.

~~~
{::include sampledata/unregistered_element.pem}
~~~

### Unregistered Claim

Contains a claim identified by the OID `1.3.6.1.4.1.32473.1` within a standard Platform element, and a claim identified by `1.3.6.1.4.1.32473.2` within a standard Key element. Expected result: should be parsed successfully, ignoring these claims, may be rejected.

~~~
{::include sampledata/unregistered_element.pem}
~~~

### Unregistered SignerInfo Attr

Contains a SignerInfo signed attr identified by the OID `1.3.6.1.4.1.32473.1` within an otherwise valid SignerInfo. Expected result: should be parsed successfully, ignoring this attr, may be rejected.

~~~
{::include sampledata/unregistered_signed_attr.pem}
~~~

# Acknowledgements

This specification is the work of a design team created by the chairs
of the RATS working group. This specification has been developed
based on discussions in that design team and also with great amounts of
input taken from discussions on the RATS mailing list.

We would like to thank Jeff Andersen and Dan Van Geest for the review comments.

We would like to thank Dave Thaler for his guidance.
