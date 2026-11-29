.. SPDX-License-Identifier: GPL-2.0-or-later
.. SPDX-FileCopyrightText: Netresearch DTT GmbH

.. include:: /Includes.rst.txt

.. _developer-api:

===
API
===

This chapter documents the public API of the nr-vault extension.

.. _api-extension-points:

Extension points and the compatibility promise
==============================================

Most interfaces in this chapter are for *calling*.
Six are for *implementing*: an extension plugs its own code into nr-vault
through them.
They carry the :php:`#[\Netresearch\NrVault\Attribute\ExtensionPoint]`
attribute, and the test suite checks this list against that attribute:

*   ``Netresearch\NrVault\Adapter\VaultAdapterInterface`` — a storage backend
    (:ref:`developer-custom-adapters`)
*   ``Netresearch\NrVault\Crypto\MasterKeyProviderInterface`` — a master-key
    source, selected by the identifier it declares and registered with the
    ``nr_vault.master_key_provider`` tag
    (:ref:`developer-custom-key-providers`)
*   ``Netresearch\NrVault\Audit\Sink\AuditSinkInterface`` — an external
    destination for audit evidence
*   ``Netresearch\NrVault\Crypto\ForeignEnvelopeRotatorInterface`` — re-wraps
    the envelopes a consuming extension stores itself
    (:ref:`api-foreign-envelope-rotator`)
*   ``Netresearch\NrVault\Service\Doctor\ReadinessCheckInterface`` — an
    additional ``vault:doctor`` control
*   ``Netresearch\NrVault\Http\CancellationSignalInterface`` — a caller-owned
    cancellation signal for a secure outbound send
    (:ref:`api-http-cancellable`)

A new method means different things to a caller and to an implementation, so
the two kinds of interface carry different promises:

Extension points
    No method is added, and no method signature changes, outside a major
    release — not even by an optional parameter.
    PHP refuses to load a class whose methods no longer match its interface,
    so either change would break every existing implementation.
    A new capability arrives as a separate interface that an implementation
    may additionally implement and a caller detects with ``instanceof``, the
    way ``CancellableHttpClientInterface`` joined ``VaultHttpClientInterface``.

All other interfaces
    Are for calling.
    A minor release may add methods to them; existing calls keep working.
    Implementing one of them outside this package is not supported, and such
    an implementation may stop loading after any update.

Removing or changing anything a caller uses — a method, a parameter, an enum
backing value, an exception class — is a breaking change for either kind and
waits for a major release.

.. _api-vault-service:

VaultService
============

The main service for interacting with the vault.

.. php:namespace:: Netresearch\NrVault\Service

.. php:interface:: VaultServiceInterface

   Main interface for vault operations.

   .. note::

      The plaintext parameters ``$secret`` / ``$newSecret`` carry the
      PHP ``#[\SensitiveParameter]`` attribute on the interface, so they
      are redacted from stack traces and ``var_dump()`` output. Mirror
      the attribute on any custom implementation.

   .. php:method:: store(string $identifier, string $secret, array $options = []): void

      Store a secret in the vault. ``$secret`` is a
      ``#[\SensitiveParameter]``.

      :param string $identifier: Friendly name, UUIDv7 or canonical ``site:<siteIdentifier>:<friendlyName>``; at most 255 bytes. A new namespace requires the exact configured site.
      :param string $secret: The secret value to store (``#[\SensitiveParameter]``).
      :param array $options: Optional configuration: ``owner`` (int BE-user UID), ``groups`` (int[] BE-group UIDs), ``context`` (string), ``expiresAt`` (int|\DateTimeInterface|null), ``metadata`` (array), ``description`` (string), ``scopePid`` (int).
      :throws ValidationException: If the identifier is invalid.
      :throws AccessDeniedException: If the per-secret ACL or the operation permission refuses the write — ``secret.create`` on a new secret, ``secret.rotate`` on an existing one, and additionally ``secret.manage_policy`` when the options change the owner or the group tiers.
      :throws EncryptionException: If encryption fails.

      Operation permissions and the per-secret ACL are two independent gates.
      Holding one never implies the other, and both are asserted before the
      value is written.

      The site component accepts 1--80 ASCII letters, digits, underscores and
      hyphens, beginning with a letter or digit. The friendly name begins with
      an ASCII letter and contains only letters, digits and underscores, with
      at least three characters. Existing encrypted namespaces remain writable
      after site rename/delete; their authenticated name is never changed
      automatically. Database collation may compare different case spellings
      equally; use the stored canonical spelling. See
      :ref:`Site secret namespaces <usage-site-secret-namespaces>`.

   .. php:method:: retrieve(string $identifier)

      Retrieve a secret from the vault.

      :param string $identifier: The secret identifier.
      :returns: The decrypted secret value or null if not found.
      :returntype: string|null
      :throws AccessDeniedException: If user lacks read permission.
      :throws SecretExpiredException: If the secret has expired.

   .. php:method:: retrieveForFrontend(string $identifier)

      Frontend-scoped counterpart of ``retrieve()``. Only secrets flagged
      ``frontend_accessible`` resolve here, and that requirement holds for
      every caller — including a request that happens to carry a backend
      session, whose ambient privileges would otherwise widen
      ``retrieve()``'s access decision. Expiry, decryption, audit logging
      and read statistics behave as in ``retrieve()``. See
      :ref:`adr-035-frontend-placeholder-allow-set`.

      :param string $identifier: The secret identifier.
      :returns: The decrypted secret value or null if not found.
      :returntype: string|null
      :throws AccessDeniedException: If the secret is not frontend-accessible, or the actor lacks read permission.
      :throws SecretExpiredException: If the secret has expired.

   .. php:method:: exists(string $identifier): bool

      Check if a secret exists.

      :param string $identifier: The secret identifier.
      :returns: True if the secret exists.

   .. php:method:: delete(string $identifier, string $reason = ''): void

      Delete a secret from the vault.

      The secret is gone for every vault operation, and there is no restore
      operation. The row is a **soft delete**, though: it is marked
      ``deleted`` and keeps its ciphertext and wrapped DEK, in the database
      and in every backup, until it is removed at the database level.
      ``vault:rotate-master-key`` does not re-wrap deleted rows, so destroying
      the master key they were wrapped under makes them unreadable. See
      :ref:`operations-decommissioning-secrets`.

      :param string $identifier: The secret identifier.
      :param string $reason: Optional reason for deletion (logged).
      :throws SecretNotFoundException: If secret doesn't exist.
      :throws AccessDeniedException: If user lacks delete permission.

   .. php:method:: assertDeletable(string $identifier): void

      Assert that ``delete()`` is permitted for this identifier — without
      deleting. Exists for callers that delete several secrets as one
      logical unit, such as a record delete spanning multiple vault fields:
      a vault delete cannot be undone through the vault, so a partially
      applied batch cannot be compensated, and the only way to keep it
      all-or-nothing is to run every permission gate up front and abort
      before the first deletion.

      A secret that does not exist returns without throwing — the goal state
      is already reached. Ask ``exists()`` to distinguish absent from
      present. Passing does **not** guarantee the subsequent delete
      succeeds: an audit-write failure, or a permission revoked in between,
      can still abort it.

      :param string $identifier: The secret identifier.
      :throws AccessDeniedException: If the current actor lacks delete permission.

   .. php:method:: rotate(string $identifier, string $newSecret, string $reason = ''): void

      Rotate a secret with a new value. ``$newSecret`` is a
      ``#[\SensitiveParameter]``.

      :param string $identifier: The secret identifier.
      :param string $newSecret: The new secret value (``#[\SensitiveParameter]``).
      :param string $reason: Optional reason for rotation (logged).
      :throws SecretNotFoundException: If the secret does not exist.
      :throws AccessDeniedException: If the per-secret ACL or the ``secret.rotate`` operation permission refuses it.
      :throws EncryptionException: If encryption fails.

   .. php:method:: setEnabled(string $identifier, bool $enabled, string $reason = ''): void

      Enable or disable a secret — the single write path for its availability.

      Disabling withdraws the secret from every read path at once: the record
      carries TCA's ``disabled`` enable column, so a disabled secret resolves
      to nothing in :php:`retrieve()`, :php:`retrieveForFrontend()` and every
      placeholder that goes through them. It stays administrable — it can be
      re-enabled, rotated, deleted, and its metadata read — and reports its
      state in :php:`SecretDetails::$enabled`.

      The state is absolute rather than a toggle: setting the state a secret
      already has is a no-op and writes no audit entry. A change is audited as
      ``metadata_update``, the same action the FormEngine path writes for the
      same column, and is all-or-nothing with that entry
      (:ref:`adr-050-local-mutation-transactions`): the coordinated stock local
      path rolls back the database transaction if the audit write fails.
      Custom integrations retain their existing compensation behavior.

      :param string $identifier: The secret identifier.
      :param bool $enabled: The availability the secret should have afterwards.
      :param string $reason: Optional justification, recorded in the audit entry alongside the direction of the change.
      :throws SecretNotFoundException: If the secret does not exist.
      :throws AccessDeniedException: If the per-secret ACL or the ``secret.manage_policy`` operation permission refuses it.

   .. php:method:: list(?string $pattern = null, bool $includeDisabled = false): array

      List accessible secrets.

      :param string|null $pattern: Optional pattern to filter identifiers (supports the ``*`` wildcard).
      :param bool $includeDisabled: Also return disabled secrets. Off by default, so a consumer asking which secrets are available keeps the answer it had; the management surfaces pass ``true``, because a disabled secret that never appears in a listing cannot be re-enabled.
      :returns: A ``list<SecretMetadata>`` of secret metadata DTOs (``Netresearch\NrVault\Domain\Dto\SecretMetadata``); each entry reports its availability in ``$enabled``.

      The pattern matches the entire identifier.
      Each ``*`` matches zero or more characters, at any position.
      Without a star, the pattern matches the complete identifier; for example,
      ``payment_key`` does not select ``payment_key_backup``.
      ``null`` omits filtering, ``*`` selects every accessible identifier, and an
      empty string selects none.
      SQL wildcard characters ``%`` and ``_`` are literal characters here.
      The service also enforces the pattern when an older storage adapter
      ignores the optional filter field.
      Its ASCII case folding preserves case-insensitive database matches;
      a backend's own case rules may already select fewer candidates.
      Matching follows the database's existing LIKE semantics.
      The filter preserves secret access checks, disabled-record visibility and
      soft-delete restrictions.
      See :ref:`adr-042-identifier-list-patterns` for the acceptance specification.

   .. php:method:: getMetadata(string $identifier): SecretDetails

      Get metadata for a secret without retrieving its value. Resolves a
      disabled secret too — metadata is not the value, and withholding it
      would hide the record from the form that re-enables it.

      :param string $identifier: The secret identifier.
      :returns: A ``SecretDetails`` DTO (``Netresearch\NrVault\Domain\Dto\SecretDetails``) with identifier, description, owner, groups, version, availability (``$enabled``), etc.
      :throws SecretNotFoundException: If secret doesn't exist.
      :throws AccessDeniedException: If user lacks permission.

   .. php:method:: http(): VaultHttpClientInterface

      Get an HTTP client that can inject secrets into requests.

      :returns: A PSR-18 compatible vault-aware HTTP client.

.. _api-encryption-service:

EncryptionService
=================

The crypto boundary: libsodium envelope encryption (per-secret DEK
wrapped by the master key).

.. php:namespace:: Netresearch\NrVault\Crypto

.. php:interface:: EncryptionServiceInterface

   Low-level encryption operations. Most callers use
   :php:`VaultServiceInterface` instead.

   .. note::

      Plaintext and key parameters (``$plaintext``, ``$encryptedValue``,
      ``$encryptedDek``, ``$oldMasterKey``, ``$newMasterKey``) carry the
      ``#[\SensitiveParameter]`` attribute on the interface.

   .. php:method:: encrypt(string $plaintext, string $identifier): EncryptedData

      Encrypt a plaintext value with a unique DEK. ``$plaintext`` is a
      ``#[\SensitiveParameter]``.

      :param string $plaintext: The value to encrypt (``#[\SensitiveParameter]``).
      :param string $identifier: Secret identifier (used as AAD).
      :returns: An ``EncryptedData`` value object (``Netresearch\NrVault\Crypto\EncryptedData``) holding the ciphertext, encrypted DEK, and nonces.
      :throws EncryptionException: If encryption fails.

   .. php:method:: decrypt(string $encryptedValue, string $encryptedDek, string $dekNonce, string $valueNonce, string $identifier, int $encryptionVersion = 1, string $encryptionAlgorithm = ''): string

      Decrypt a previously encrypted value. ``$encryptedValue`` and
      ``$encryptedDek`` are ``#[\SensitiveParameter]``.

      :param string $encryptedValue: Base64-encoded ciphertext (``#[\SensitiveParameter]``).
      :param string $encryptedDek: Base64-encoded encrypted DEK (``#[\SensitiveParameter]``).
      :param string $dekNonce: Base64-encoded DEK nonce.
      :param string $valueNonce: Base64-encoded value nonce.
      :param string $identifier: Secret identifier (used as AAD).
      :param int $encryptionVersion: Stored per-secret encryption version. Defaults to ``ENCRYPTION_VERSION_LEGACY`` (1), where the algorithm is derived from host capabilities.
      :param string $encryptionAlgorithm: Stored per-secret algorithm marker. Required for version 2+, must be ``''`` for version 1.
      :returns: The decrypted plaintext.
      :throws EncryptionException: If decryption fails or the marker is unknown on this host.

   .. php:method:: generateDek(): string

      Generate a new Data Encryption Key.

      :returns: A 32-byte random key.

   .. php:method:: calculateChecksum(string $plaintext): string

      Calculate a value checksum for change detection. ``$plaintext`` is
      a ``#[\SensitiveParameter]``.

      :param string $plaintext: The secret value (``#[\SensitiveParameter]``).
      :returns: SHA-256 hash (64 hex characters).

   .. php:method:: reEncryptDek(string $encryptedDek, string $dekNonce, string $identifier, string $oldMasterKey, string $newMasterKey, int $encryptionVersion = 1, string $encryptionAlgorithm = ''): ReEncryptedDek

      Re-encrypt a DEK with a new master key (used during master-key
      rotation). ``$encryptedDek``, ``$oldMasterKey`` and
      ``$newMasterKey`` are ``#[\SensitiveParameter]``.

      :param string $encryptedDek: Current encrypted DEK (``#[\SensitiveParameter]``).
      :param string $dekNonce: Current DEK nonce.
      :param string $identifier: Secret identifier.
      :param string $oldMasterKey: Previous master key (``#[\SensitiveParameter]``).
      :param string $newMasterKey: New master key (``#[\SensitiveParameter]``).
      :param int $encryptionVersion: Stored per-secret encryption version.
      :param string $encryptionAlgorithm: Stored per-secret algorithm marker (required for version 2+).
      :returns: A ``ReEncryptedDek`` value object (``Netresearch\NrVault\Crypto\ReEncryptedDek``).

      The DEK is re-wrapped with the SAME algorithm the secret was encrypted
      with; the version and algorithm markers are unchanged by the operation.

.. _api-envelope-codec:

EnvelopeCodec
=============

Envelope encryption for a payload you keep in ONE column of your own table
(:ref:`ADR-032 <adr-032-portable-envelope-codec>`). Use this instead of
:php:`EncryptionServiceInterface` when you have a blob rather than the vault's
seven-column layout.

.. php:namespace:: Netresearch\NrVault\Crypto

.. php:interface:: EnvelopeCodecInterface

   .. php:const:: MARKER

      ``'nrv1:'`` — the version marker of the envelopes :php:`seal()` produces.
      A stored value is self-identifying, so a column can hold sealed and
      unsealed values during a migration.

   .. php:method:: seal(string $plaintext, string $identifier): string

      Encrypt a payload into a single string. ``$plaintext`` is a
      ``#[\SensitiveParameter]``.

      :param string $plaintext: The payload to protect (``#[\SensitiveParameter]``).
      :param string $identifier: Context label bound to the ciphertext as additional authenticated data. Use a stable, per-purpose value (a column or use-case name), never a per-row one.
      :returns: ``MARKER`` + base64-encoded JSON envelope.
      :throws EncryptionException: If encryption fails or the master key is unavailable.

   .. php:method:: open(string $sealed, string $identifier): string

      Decrypt a sealed string. The stored change-detection checksum is not
      verified — integrity comes from the AEAD tag, which is always checked.

      :param string $sealed: A string produced by :php:`seal()`.
      :param string $identifier: The SAME identifier the payload was sealed with.
      :returns: The decrypted payload.
      :throws EnvelopeFormatException: If the string is not a well-formed envelope.
      :throws EncryptionException: If authentication fails, the algorithm marker is unknown on this host, or the master key is unavailable.

   .. php:method:: isSealed(string $value): bool

      Whether a stored value is an envelope, as opposed to a plain value written
      before sealing was introduced.

   .. php:method:: rewrap(string $sealed, string $identifier, string $oldMasterKey, string $newMasterKey): string

      Re-wrap the envelope's DEK from one master key to another, leaving the
      payload ciphertext untouched — nothing is decrypted. This is the primitive
      behind :php:`ForeignEnvelopeRotatorInterface`; you normally reach it through
      :php:`EnvelopeRotationContext::rewrap()` rather than calling it directly.

.. warning::

   :php:`seal()` wraps the payload's DEK with the CURRENT master key, and that
   wrapped DEK lives in YOUR table where ``vault:rotate-master-key`` cannot reach
   it. If you seal payloads you MUST also register a
   :php:`ForeignEnvelopeRotatorInterface` (below), or your data becomes
   permanently undecryptable the first time an operator rotates the master key.

.. _api-foreign-envelope-rotator:

ForeignEnvelopeRotator
======================

How a consuming extension joins master-key rotation
(:ref:`ADR-033 <adr-033-foreign-envelope-rotation>`). Tag your implementation:

.. code-block:: yaml
   :caption: Configuration/Services.yaml (in YOUR extension)

   Vendor\Extension\Crypto\MyEnvelopeRotator:
     tags: ['nrvault.foreign_envelope_rotator']

.. php:interface:: ForeignEnvelopeRotatorInterface

   .. php:method:: getIdentifier(): string

      Short label naming your extension and the data it owns, for the
      operator-facing rotation report (e.g. ``nr-llm: agent run state``).

   .. php:method:: getTables(): array

      Every table :php:`rewrapAll()` writes to. The command refuses to rotate when
      one of them is mapped to a different database connection than
      ``tx_nrvault_secret``, because atomicity across two connections is a
      fiction.

   .. php:method:: countEnvelopes(): int

      How many sealed envelopes you hold. Called outside the transaction, for the
      dry-run report and the operator summary. Throwing aborts the rotation
      before anything is touched.

   .. php:method:: rewrapAll(EnvelopeRotationContext $context): int

      Re-wrap every envelope you own; return how many. Runs INSIDE the vault's
      rotation transaction, after the vault's own secrets and before the commit.

      Do not open, commit or roll back a transaction, and do not swallow
      failures: throwing rolls the ENTIRE rotation back, which is deliberate —
      a partial rotation leaves data wrapped under a key the operator has been
      told to destroy. Work in batches; the whole pass is one transaction.

      On MySQL/MariaDB and PostgreSQL that transaction runs in
      ``READ COMMITTED``, so each batch sees rows other sessions committed in
      the meantime. Page by key (``WHERE uid > :last ORDER BY uid``), not by
      ``OFFSET``: a row deleted behind an offset shifts the rest, and the row
      that moves into the gap is never re-wrapped.

.. php:class:: EnvelopeRotationContext

   Handed to :php:`rewrapAll()`. It closes over the old and new master keys and
   exposes only the operation, so you move envelopes between keys without ever
   holding key material.

   .. php:method:: rewrap(string $sealed, string $identifier): string

      Re-wrap one envelope's DEK. The payload is not decrypted.

   .. php:method:: isSealed(string $value): bool

      For skipping rows written before you started sealing.

.. _api-secret-redactor:

SecretRedactor
==============

The shared catalogue of recognisable secret shapes
(:ref:`ADR-031 <adr-031-shared-secret-pattern-catalogue>`), used by this
extension's plaintext scanner and available to any consumer that needs to mask
secrets in log lines, error messages or outbound payloads.

This is a best-effort net for secrets that have already escaped their proper
home. It recognises the catalogued shapes and nothing else, and is not a
substitute for keeping secrets in the vault.

.. php:namespace:: Netresearch\NrVault\Secret

.. php:interface:: SecretRedactorInterface

   .. php:method:: redact(string $text, bool $includeEmails = false): string

      Replace every recognised secret occurrence in free text with a mask.

      :param bool $includeEmails: Also mask e-mail addresses. Off by default: an address is personal data rather than a secret, and masking one inside, say, a model prompt changes what the text says.
      :returns: The masked text. If the regex engine gives up on a pathological input the text is returned as-is rather than emptied.

   .. php:method:: isSecretIdentifier(string $identifier, SecretIdentifierKind $kind): bool

      Whether a name reads as secret-bearing within its namespace. The kind
      matters: database columns and configuration keys are suffix-anchored, while
      environment variables use a broad substring rule. A name check alone is not
      enough — ``GITHUB_PAT`` says nothing about being secret — so pair it with
      :php:`identifyValue()` or :php:`redact()` on the value.

   .. php:method:: identifyValue(string $value)

      The shape name when the WHOLE value is a known secret format, else null.
      Leading and trailing whitespace is ignored.

      :returns: ``string|null`` — the matched shape name, or null.

.. php:enum:: SecretIdentifierKind

   ``DatabaseColumn``, ``ConfigurationKey``, ``EnvironmentVariable`` — the three
   identifier namespaces, deliberately not merged into one rule set.

.. _api-usage-examples:

Usage examples
--------------

.. _api-example-storing:

Storing a secret
~~~~~~~~~~~~~~~~

.. code-block:: php
   :caption: Store a secret with VaultService

   use Netresearch\NrVault\Service\VaultServiceInterface;

   class MyService
   {
       public function __construct(
           private readonly VaultServiceInterface $vault,
       ) {}

       public function storeApiKey(string $apiKey): void
       {
           $this->vault->store(
               'my_extension_api_key',
               $apiKey,
               [
                   'description' => 'API key for external service',
                   'groups' => [1, 2], // Admin, Editor groups
                   'context' => 'payment',
                   'expiresAt' => time() + 86400 * 90, // 90 days
               ]
           );
       }
   }

The ``metadata`` option replaces the stored metadata map. To add or change
single entries of an existing secret, pass ``mergeMetadata`` instead: the
service merges the entries into the map it reads inside the store's own
mutation, so with the local storage adapter a metadata write committed by
another vault call is kept. The two options cannot be combined.

.. _api-example-record-link:

Linking a secret to its record
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Orphan cleanup (the :guilabel:`Vault Orphan Cleanup` scheduler task and
:ref:`vault:cleanup-orphans <command-cleanup-orphans>`) only considers secrets
that carry a record link in their ``metadata``. Build the link with
:php:`\Netresearch\NrVault\Hook\RecordLinkFactoryInterface` (inject it) and
pass it as the ``metadata`` option. The factory links the live record: given
the uid of a workspace version, it links the version's live uid, so publishing
does not orphan the secret. Keys such as ``table``, ``field`` or ``uid`` passed
at the top level of ``$options`` are not metadata; the service ignores them.

.. code-block:: php
   :caption: Store a secret with a record link

   use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
   use Netresearch\NrVault\Hook\RecordLinkFactoryInterface;

   public function __construct(
       private readonly VaultServiceInterface $vault,
       private readonly RecordLinkFactoryInterface $recordLinkFactory,
   ) {}

   // ...

   $this->vault->store($identifier, $value, [
       'metadata' => $this->recordLinkFactory->forField(
           SecretRecordLink::SOURCE_TCA_FIELD,
           'tx_myext_settings',
           'api_key',
           $recordUid,
       ),
   ]);

:php:`SecretRecordLink::forField()` builds the same link from the uid as given;
use it only with a uid that is already the live one.

The vault field hooks (TCA and FlexForm fields, record copies) and both
migration paths write this link themselves. Inside a workspace the hooks link
the live record, never the uid of a workspace version.
Discarding a workspace version deletes a secret entered on that version once no row of the table holds the identifier any more, soft-deleted rows included.
A version that shares the live record's secret therefore leaves it alone.
A version starts with the live record's identifier. Writing its vault field stores a draft secret for the version whenever another row holds the submitted identifier, and clearing the field only empties the version's field, so the live secret changes only through publishing. A save that names the live identifier while the version already has a draft (a second browser tab, for instance) rotates that draft.
A translation that shares the default record's secret (``l10n_mode = exclude``) shares the version's draft in the workspace.
Publishing a changed field rotates the live secret in place to the draft's value: the live record keeps its identifier, and the secret keeps its owner, groups, write groups, expiry, description and record link. Every row that held the draft, a following translation version included, gets the live identifier back, and the draft is deleted. The publishing user needs the rights to read the draft and rotate the live secret; without them the field is not published, the live record keeps its secret and value, the error is logged, and the draft is deleted with the version.
Publishing a cleared field clears the live record; its secret is deleted once no row holds it. A draft where the live record had no secret becomes the live record's secret.
FlexForm vault fields do not get their own secret in a workspace yet (see `#604 <https://github.com/netresearch/t3x-nr-vault/issues/604>`__).
A record soft-deleted by a cascade (a page delete, inline children, translations) or by publishing a delete placeholder keeps its secret, so a restore from the recycler finds it.
A record deleted by its own delete command loses its secret at once, unless one of its workspace versions shares the identifier (see `#596 <https://github.com/netresearch/t3x-nr-vault/issues/596>`__).
A delete in a workspace, of a table with workspace support, keeps the secret of a TCA vault field: core only turns the record's version into a delete placeholder there, and publishing that placeholder soft-deletes the live record, which keeps its secret as after a cascade.
A record that exists only in the workspace is discarded by such a delete, and its secret is deleted with it, behind the same delete check as a live delete.
FlexForm vault fields are not covered (see `#604 <https://github.com/netresearch/t3x-nr-vault/issues/604>`__).
Orphan cleanup removes a kept secret that has a record link once the record is gone; a secret created before the link was introduced has none and stays.
A discard while no DataHandler command map is being processed keeps the secret; core's ``cleanup:versions`` command is such a caller.
A ``deleteAction()`` inside a command, as ``version_swap`` makes, is handled.

.. _api-example-retrieving:

Retrieving a secret
~~~~~~~~~~~~~~~~~~~

.. code-block:: php
   :caption: Retrieve a secret value

   public function getApiKey(): ?string
   {
       return $this->vault->retrieve('my_extension_api_key');
   }

.. _api-http-client:

Vault HTTP client
-----------------

The vault provides a PSR-18 compatible HTTP client that can inject secrets
into requests without exposing them to your code. Configure authentication
with :php:`withAuthScheme()` (see :ref:`api-http-auth-scheme`), then use
standard :php:`sendRequest()`.

.. _api-http-direct-injection:

Direct injection (recommended)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: php
   :caption: Inject VaultHttpClientInterface

   use GuzzleHttp\Psr7\Request;
   use Netresearch\NrVault\Http\AuthScheme;
   use Netresearch\NrVault\Http\AuthSchemeHttpClientInterface;
   use Netresearch\NrVault\Http\VaultHttpClientInterface;

   final class ExternalApiService
   {
       public function __construct(
           private readonly VaultHttpClientInterface $httpClient,
       ) {}

       public function fetchData(): array
       {
           if (!$this->httpClient instanceof AuthSchemeHttpClientInterface) {
               throw new \LogicException('The installed nr-vault does not support withAuthScheme().');
           }

           // Configure authentication, then use standard PSR-18
           $client = $this->httpClient->withAuthScheme('api_token', AuthScheme::bearer());

           $request = new Request('GET', 'https://api.example.com/data');
           $response = $client->sendRequest($request);

           return json_decode($response->getBody()->getContents(), true);
       }
   }

.. _api-http-via-service:

Via VaultService
~~~~~~~~~~~~~~~~

.. code-block:: php
   :caption: HTTP client via VaultService

   use GuzzleHttp\Psr7\Request;
   use Netresearch\NrVault\Http\AuthScheme;
   use Netresearch\NrVault\Http\AuthSchemeHttpClientInterface;

   $http = $this->vaultService->http();
   if (!$http instanceof AuthSchemeHttpClientInterface) {
       throw new \LogicException('The installed nr-vault does not support withAuthScheme().');
   }

   $client = $http->withAuthScheme('stripe_api_key', AuthScheme::bearer());

   $request = new Request(
       'POST',
       'https://api.stripe.com/v1/charges',
       ['Content-Type' => 'application/json'],
       json_encode($payload),
   );

   $response = $client->sendRequest($request);

.. php:namespace:: Netresearch\NrVault\Http

.. php:interface:: VaultHttpClientInterface

   PSR-18 compatible HTTP client with vault-based authentication.
   Extends :php:`Psr\Http\Client\ClientInterface`.

   .. php:method:: withAuthentication(string $secretIdentifier, SecretPlacement $placement = SecretPlacement::Bearer, array $options = []): static

      Create a new client instance configured with authentication.
      Returns an immutable instance - the original is unchanged.

      Deprecated: use :php:`withAuthScheme()` of
      :php:`AuthSchemeHttpClientInterface` instead
      (:ref:`api-http-auth-scheme`).
      The method stays until the next major release.

      :param string $secretIdentifier: Vault identifier for the secret.
      :param SecretPlacement $placement: How to inject the secret.
      :param array $options: Additional options (headerName, prefix, queryParam, bodyField, usernameSecret, reason).
      :returns: New client instance with authentication configured.

   .. php:method:: withOAuth(OAuthConfig $config, string $reason = 'OAuth2 API call'): static

      Create a new client instance configured with OAuth 2.0 authentication.

      :param OAuthConfig $config: OAuth configuration.
      :param string $reason: Audit log reason.
      :returns: New client instance with OAuth configured.

   .. php:method:: withReason(string $reason): static

      Create a new client instance with a custom audit reason.

      :param string $reason: Audit log reason for requests.
      :returns: New client instance with reason configured.

   .. php:method:: withTimeout(int $seconds): static

      Create a new client instance with a request timeout override.
      Applies Guzzle's ``timeout`` option (total request duration) to every
      request sent through the returned instance, authenticated or not — use
      it for long-running API calls that exceed the instance-wide
      :php:`$GLOBALS['TYPO3_CONF_VARS']['HTTP']['timeout']`. Connection
      establishment (``connect_timeout``) stays platform-managed.

      :param int $seconds: Timeout in seconds; non-positive values mean "no override" and fall back to the platform default.
      :returns: New client instance with the timeout configured.

   .. php:method:: sendRequest(RequestInterface $request): ResponseInterface

      Send an HTTP request (PSR-18 method).

      :param RequestInterface $request: PSR-7 request.
      :returns: PSR-7 response.
      :throws ClientExceptionInterface: If request fails.

.. _api-oauth-token-handling:

OAuth token handling
--------------------

:php:`OAuthConfig` supports ``client_credentials`` and ``refresh_token`` grants.
The client ID, client secret and optional refresh token are Vault identifiers.
:php:`OAuthTokenManager` retrieves their values and sends a form-encoded POST
to ``tokenEndpoint``. Requested ``scopes`` become a space-separated ``scope``
field; ``additionalParams`` adds deployment-specific fields such as ``audience``.
For the refresh grant, the form carries ``grant_type=refresh_token`` and the
retrieved ``refresh_token``.

:php:`OAuthTokenManager::getAccessToken()` returns the access-token string and
caches the token within that manager instance. Responses without ``expires_in``
default to a 3600-second lifetime; responses without ``token_type`` default to
``Bearer``. A valid cached token is reused until its configured expiry buffer
requires a refresh. ``clearCache($config)`` removes only that configuration's
entry; ``clearCache()`` and ``clearToken()`` remove all entries. The manager's
destructor also clears its cached references.

On the factory-built :php:`sendCancellable()` path, uncached token requests
receive the caller's cancellation signal. Caller-supplied clients retain the
blocking path for both the token request and the authenticated API call.

.. _api-http-additional-body-credentials:

Additional body credentials
---------------------------

:php:`AdditionalSecretHttpClientInterface` is an optional calling capability
extending :php:`VaultHttpClientInterface`.
Feature-detect it before combining primary authentication with an independently
stored body credential, for example client Basic authentication plus an RFC-8693
subject token.
An older implementation remains usable through the original interface; a caller
requiring the extra credential must fail closed when the capability is absent.

.. php:interface:: AdditionalSecretHttpClientInterface

   .. php:method:: withAdditionalBodyField(string $secretIdentifier, string $bodyField): static

      Return an immutable clone with an additional Vault identifier bound to a
      body field.
      Authentication, OAuth, reason and timeout clones preserve these bindings.

      :param string $secretIdentifier: Canonical Vault UUIDv7, a 3–255 byte ASCII friendly name, or ``site:<siteIdentifier>:<friendlyName>`` using the storage grammar. ASCII control characters are refused. Site existence is checked when creating the credential, not when binding an existing identifier to the request.
      :param string $bodyField: Simple ASCII field name matching ``[A-Za-z_][A-Za-z0-9_]{0,63}``.
      :returns: A new client retaining the existing primary authentication.
      :throws InvalidArgumentException: Malformed identifiers or names, duplicate fields, a collision with the primary BodyField, or more than eight bindings.

.. code-block:: php
   :caption: Client authentication and a separate subject token

   use Netresearch\NrVault\Http\AdditionalSecretHttpClientInterface;
   use Netresearch\NrVault\Http\AuthScheme;
   use Netresearch\NrVault\Http\AuthSchemeHttpClientInterface;

   // $http is the injected VaultHttpClientInterface.
   if (!$http instanceof AuthSchemeHttpClientInterface) {
       throw new \LogicException('The installed nr-vault does not support withAuthScheme().');
   }
   $http = $http->withAuthScheme('exchange_client', AuthScheme::basicAuth());
   if (!$http instanceof AdditionalSecretHttpClientInterface) {
       throw new \RuntimeException('Additional body credentials are required.');
   }
   $http = $http
       ->withAdditionalBodyField('actor_subject', 'subject_token')
       ->withReason('Actor-bound token exchange');
   // Send a PSR-7 request containing only the nonsecret exchange fields.

Bindings are injected into form-encoded bodies or JSON objects inside the
existing Vault boundary.
For OAuth, additional resource credentials are read before acquiring a token,
so a denied read prevents even token-endpoint contact.
An OAuth binding applies to the resource request, never the OAuth token leg.
Existing nonsecret fields survive; a bound field's existing value is replaced.
JSON scalars, arrays and malformed JSON fail before transport contact.
A denied or missing additional secret also prevents transport contact.
Already-cancelled sends retrieve neither primary nor additional credentials.

Blocking, cancellable and streaming sends share this injection path and the
secured transport's host, SSRF, DNS-pin and redirect checks.
Each secret read retains the Vault access audit, and the request writes its
existing HTTP outcome audit without body values.
The API exposes neither a plaintext getter nor an underlying transport.
See :ref:`adr-041-additional-body-credentials` for the decision.

.. _api-http-cancellable:

Cancelling an outbound request
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

PSR-18 returns a response, never a handle, so :php:`sendRequest()` cannot be
aborted once it is running — a caller whose own work was cancelled still waits
out the timeout. :php:`CancellableHttpClientInterface` adds a second send that
polls a caller-supplied signal and tears the socket down when it turns true.

It is a *send*, not an exported handle, and that is a security property rather
than a matter of taste. Four of this client's protections — the scheme
allowlist, the ``allowed_hosts`` gate, the credential injection and the audit
write — are statements inside the sending method, not middleware on the handler
stack, so they do not travel with a transport. The rule the package holds to is
therefore narrow and sharp: **nothing hands you a client that already carries a
vault secret**, and :php:`VaultHttpClient` is the only place nr-vault attaches a
secret to *your* request. There is no send you can drive that puts a vault
secret on the wire without those four: every public method of that class returns
a configured clone, a PSR-7 response or a bool, and
:php:`sendCancellable()` takes no options parameter — asserted by
``VaultHttpClientCancellableTest::theCredentialBearingClientExportsNoTransportAndNoPromise()``.

nr-vault sends two credentials of its own on paths that are not your request and
do not carry all four: the ``X-Vault-Token`` header of the transit master-key
provider, on a plain Guzzle client, and the ``client_secret`` of the OAuth token
leg, which applies the ``allowed_hosts`` gate, writes one ``oauth_token_request``
audit row per attempted round trip, and rides :php:`sendCancellable()`'s
cancellation signal (issue #303). They are listed in
:ref:`adr-037-cancellable-outbound-send`.

Building a hardened transport *without* vault credentials remains a supported,
public case: :php:`SecureHttpClientFactory::create()` and
:php:`createCancellable()` return one, carrying the SSRF reject middleware and
the ``CURLOPT_RESOLVE`` DNS pin — and no secret, no allowlist gate, no audit
write.

The interface is separate from :php:`VaultHttpClientInterface` and purely
additive, so consumers feature-detect instead of raising a version floor:

.. code-block:: php
   :caption: Aborting a call when the surrounding operation is cancelled

   use Netresearch\NrVault\Http\AuthScheme;
   use Netresearch\NrVault\Http\CancellableHttpClientInterface;
   use Netresearch\NrVault\Http\CancellationSignalInterface;
   use Netresearch\NrVault\Exception\RequestCancelledException;

   final class RunCancellationSignal implements CancellationSignalInterface
   {
       public function __construct(private readonly MyRunState $run) {}

       public function isCancelled(): bool
       {
           return $this->run->wasCancelled();
       }
   }

   // $http: the narrowed client from the "Vault HTTP client" section
   $client = $http
       ->withAuthScheme('tool_api_key', AuthScheme::bearer())
       ->withReason('MCP tool call')
       ->withTimeout(15);

   try {
       $response = $client instanceof CancellableHttpClientInterface && $client->supportsCancellation()
           ? $client->sendCancellable($request, new RunCancellationSignal($run))
           : $client->sendRequest($request);
   } catch (RequestCancelledException $e) {
       // The call was abandoned on purpose; the audit log already recorded it.
   }

The signal is polled once before the request is sent and then between ticks of
the transport event loop. Implementations must be cheap and must not throw:
the method is called several times a second per in-flight request, and it runs
after the credential has been injected. A signal that throws anyway still leaves
an audit row — the write is in a ``finally`` — but the exception reaches the
caller unchanged
(``VaultHttpClientCancellableTest::aSignalThatThrowsMidFlightStillLeavesAnAuditRow()``).

.. note::

   Where a guarantee in this section names a test, that test is in
   ``Tests/Unit/Http/VaultHttpClientCancellableTest.php`` or
   ``Tests/Unit/Http/VaultHttpClientTest.php`` and enforces the sentence it is
   named in; each fixed literal listed below is asserted by a test as well,
   through the outcome-to-test table in
   :ref:`adr-037-cancellable-outbound-send`, which names one per row.

   Two statements here name none and are descriptions rather than pinned
   guarantees: what :php:`SecureHttpClientFactory::create()` and
   :php:`createCancellable()` hand out, and the invariant sentence introducing
   this section — whose operative half, that no send you can drive skips the
   four protections, does name one.

.. note::

   When this client builds the transport itself, it comes from
   :php:`SecureHttpClientFactory` and carries the same hardened options, the
   same SSRF/DNS-pin middleware
   (``ssrfDnsPinIsInstalledOnTheCancellableTransport()``) and the same timeout
   as the blocking client
   (``theTransportTheClientResolvesForItselfCarriesTheRememberedTimeout()``) —
   cancellation is an early exit, never an extension.

   A PSR-18 client you injected into :php:`VaultHttpClient`'s constructor is
   never replaced by a transport
   (``anInjectedGuzzleClientIsNeverSwappedForACancellableTransport()``):
   :php:`supportsCancellation()` reports false for such an instance and
   :php:`sendCancellable()` completes the call blocking, on your client. The one
   exception is :php:`withTimeout()`, which has to bake the override into a
   client and therefore rebuilds one from the factory — the clone it returns
   reports :php:`supportsCancellation()` **true**
   (``withTimeoutRebuildsACallerSuppliedClientAndTurnsCancellationOn()``).

   A client obtained from :php:`VaultServiceInterface::http()` supports
   cancellation on any platform with ``curl_multi_*``, through the withers
   included (``cancellationSurvivesTheWithersAndTheProductionFactory()``);
   without that extension it degrades. Ask
   :php:`supportsCancellation()` rather than assuming either.

How long a call may run follows the transport's total ``timeout``. With one
set — the platform value or :php:`withTimeout()` — libcurl enforces it, and a
defensive wall-clock bound of ``timeout + connect_timeout + 5 s`` sits above
it. Without one (``timeout = 0``, the default on TYPO3 13.4 and 14.3), the call
is not bounded in duration, as :php:`sendRequest()` is not: it ends when the
server has sent nothing — no final response head, no body byte after one — for
60 seconds (:php:`SecureHttpClientFactory::STREAMING_IDLE_BUDGET_SECONDS`).
Interim ``1xx`` heads and the raw bytes after an unsolicited
``101 Switching Protocols`` count as nothing. A server trickling a byte every
few seconds keeps the call open, exactly as it keeps :php:`sendRequest()` open;
set a ``timeout`` or call :php:`withTimeout()` for a hard ceiling. The OAuth
token leg follows the same rule. Before this rule, a call without a total
timeout was aborted after ``connect_timeout + 5 s`` however much the server was
still sending; :ref:`adr-040-cancellable-send-bounds-silence` records the
change.

Every :php:`sendCancellable()` writes exactly one audit row — and so does every
:php:`sendRequest()` and every :php:`sendStreaming()`, which writes the same
three actions (see below) — so the log is complete with respect to calls and not
merely to egress. The outcome-to-test table in
:ref:`adr-037-cancellable-outbound-send` is the enumeration that backs this
sentence: one row per way a call can end, one named test per row. Three actions
can result, and each means one thing — the
action is what you filter and count on, so none of them needs the error message
to be understood:

``http_call_cancelled`` (badge: warning)
   The signal stopped an **in-flight** request. The credential was retrieved,
   injected and handed to the transport: treat it as exposed. Nothing else is
   filed under this action, so "which calls were abandoned after their
   credential went out?" is a query on this one value
   (``theTwoCancellationOutcomesAreToldApartByTheirAction()``).

``http_call_cancelled_before_send`` (badge: info)
   The signal was already set when the send began. No secret was retrieved and
   nothing was handed to the transport. Its own action so you can exclude these
   rows by query rather than by reading messages
   (``cancellingBeforeSendReadsNoSecretAndStillLeavesADistinguishableRow()``).

``http_call`` with ``success = false``
   Everything that failed rather than was cancelled — a refused scheme or host,
   a transport that could not be built, a credential that could not be obtained,
   a transport error, the defensive wall-clock bound, the idle bound, a
   settlement that is not a response, or a throw from your signal or the
   ticker. Nobody asked for those, so they sit with the other failures. ADR-037
   and ADR-040 list the test for each.

Within an action, the row's error message is a fixed literal shown under the
badge:

``Request cancelled before send: nothing egressed and no secret was retrieved``
   The pre-flight refusal.

``Request cancelled after send began: credential injected and transfer handed to the transport``
   In the usual case the bytes are already out; if the signal turns true before
   the first tick they may not be, which is why the literal does not claim more
   than it can.

``Cancellable transfer exceeded its wall-clock budget and was aborted``
   The defensive bound above the curl timeouts tripped, i.e. the transport
   stopped settling its promise.

``Cancellable transfer received nothing within its idle limit and was aborted``
   No total ``timeout`` is set, and the server sent nothing — no final head, no
   body byte after one — for 60 seconds.

``Cancellable transport settled with a value that is not an HTTP response``
   The transfer settled with something unusable.

``Cancellable transfer aborted by an unexpected error after the credential was injected: …``
   Guzzle's option handling, your signal or the ticker threw.

``Blocking send aborted by an unexpected error after the credential was injected: …``
   The degraded blocking branch threw something that is not a PSR-18
   ``ClientExceptionInterface``. The same literal can appear for a plain
   :php:`sendRequest()`, which runs the same send-and-audit helper.

``Cancellable transport could not be built; nothing was sent: …``
   Building the transport for :php:`sendCancellable()` threw. It is built after
   the two guards and before the credential is read, so nothing egressed and no
   secret was retrieved. This one is specific to :php:`sendCancellable()`.

``Cancellable transfer was rejected``
   The promise rejected with a reason that is not a ``Throwable``, so there is
   no foreign message to append. Specific to :php:`sendCancellable()`.

``Request refused before any secret was read: unsupported URI scheme "…"``
   The URI was neither ``http`` nor ``https``. The scheme is in the message
   because the audit context records method, host, path and status only.

``Request refused before any secret was read: host is not in the allowed hosts list``
   ``$GLOBALS['TYPO3_CONF_VARS']['HTTP']['allowed_hosts']`` refused the
   destination. The host is on the row, in the context. The gate also refuses a
   hostname it cannot resolve to a checked address, so this message covers a
   destination that is not in DNS at all — a host served by ``/etc/hosts``, by
   an NSS module or by a container runtime's resolver needs a literal
   ``allowed_hosts`` entry, and
   :ref:`adr-038-unresolvable-host-is-refused` says why.

``Credential injection failed; nothing was sent: …``
   The vault read, or the OAuth token leg, threw. Nothing egressed.

The last three appear for :php:`sendRequest()` as well: they are refusals of a
call that was asked for, and a call that was asked for shows up in the log.
The exception you receive is unchanged by that row — pinned by three
characterization tests in ``VaultHttpClientTest``, written before the rows
existed.

See :ref:`adr-037-cancellable-outbound-send` for the transport details and
:ref:`adr-040-cancellable-send-bounds-silence` for the timeout rules. On the
factory-built cancellable path, an uncached OAuth token round trip receives the
same cancellation signal as the authenticated API call. A still-valid cached
token requires no round trip. A caller-supplied client keeps its own transport
semantics, so its token and API legs use the blocking path together.

.. php:interface:: CancellableHttpClientInterface

   An outbound send that can be aborted while it is still on the wire.
   Implemented by :php:`VaultHttpClient` alongside
   :php:`VaultHttpClientInterface`.

   .. php:method:: sendCancellable(RequestInterface $request, CancellationSignalInterface $signal): ResponseInterface

      Send an HTTP request, aborting the transfer as soon as ``$signal`` says
      so. Runs the same guard sequence as :php:`sendRequest()`: scheme
      allowlist, host allowlist, credential injection, audit write.

      Accepts no per-request transport options, deliberately — see
      :ref:`adr-037-cancellable-outbound-send`.

      When :php:`supportsCancellation()` is false the call still completes,
      blocking, with an ordinary ``http_call`` audit row. It degrades; it does
      not fail
      (``aNonGuzzleInnerClientDegradesToABlockingSendWithAnOrdinaryAuditRow()``).

      :param RequestInterface $request: PSR-7 request.
      :param CancellationSignalInterface $signal: Polled before the send and between transport ticks.
      :returns: PSR-7 response.
      :throws RequestCancelledException: If the signal aborted the call.
      :throws ClientExceptionInterface: If the transfer itself failed.
      :throws VaultException: If the scheme or host is rejected, or secret retrieval fails.

   .. php:method:: supportsCancellation(): bool

      Whether this instance can abort a transfer in flight. False when the
      platform has no ``curl_multi_*`` support, and false when the inner client
      was supplied by the caller instead of built by
      :php:`SecureHttpClientFactory` — a supplied client may carry your own
      middleware or proxy, so it stays the one that sends. A *pre-flight* signal
      is still honoured in either case, because nothing has egressed yet, and
      the call is still audited
      (``aPreFlightSignalIsHonouredEvenWhenCancellationIsUnsupported()``).

.. php:interface:: CancellationSignalInterface

   .. php:method:: isCancelled(): bool

      Return true to abort the in-flight request. Must not throw, and must be
      cheap.

.. _api-http-streaming:

Reading a response while it arrives
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

:php:`sendRequest()` and :php:`sendCancellable()` return once the whole body
has arrived, so a caller that asked a provider for a streamed answer sees the
first byte only at the end. :php:`StreamingHttpClientInterface` adds a send
that returns as soon as the response head and the first body bytes are in, or
the transfer has ended, with a body that reads the rest from the wire.

The returned head is always the origin's. A ``1xx`` interim head, and the
``200 Connection established`` reply of a tunnelling proxy (which Guzzle 7
reports as a head of its own), are replaced by the head that follows them.

The transfer runs on the same curl-multi transport as
:php:`sendCancellable()`, with the ``CURLOPT_RESOLVE`` DNS pin, the SSRF
middleware and the hardened options. Guzzle's ``stream`` option is never set:
it would route the request to a handler that ignores the pin. The scheme
allowlist, the ``allowed_hosts`` gate and the credential injection run through
the same code as :php:`sendRequest()`.

Like :php:`CancellableHttpClientInterface`, the interface is separate and
additive, so consumers feature-detect it:

.. code-block:: php
   :caption: Reading a server-sent event stream line by line

   use Netresearch\NrVault\Http\AuthScheme;
   use Netresearch\NrVault\Http\StreamingHttpClientInterface;

   // $http: the narrowed client from the "Vault HTTP client" section
   $client = $http
       ->withAuthScheme('openai_api_key', AuthScheme::bearer())
       ->withReason('Chat completion stream')
       ->withTimeout(120);

   if ($client instanceof StreamingHttpClientInterface && $client->supportsStreaming()) {
       $response = $client->sendStreaming($request, $signal);
   } else {
       $response = $client->sendRequest($request);
   }

   $body = $response->getBody();
   $buffer = '';
   while (!$body->eof()) {
       $buffer .= $body->read(8192);
       while (($end = strpos($buffer, "\n")) !== false) {
           $this->handleLine(substr($buffer, 0, $end));
           $buffer = substr($buffer, $end + 1);
       }
   }

The loop has no ``try`` on purpose. When :php:`read()` throws, stop reading:
a failed body never reaches :php:`eof()`, so a loop that catches the exception
and goes on asking :php:`eof()` never ends.

What the body does:

*   :php:`read()` returns the bytes that have arrived. When none have, it drives
    the transport until some arrive or the transfer ends.
*   End of stream means the transfer completed and every byte was read. A
    transfer that fails after the headers throws from :php:`read()` once the
    bytes that did arrive are handed out — a ``VaultException`` whose previous
    exception is the transport's. It never ends as a short body.
*   :php:`__toString()` throws instead of returning part of a body — a
    deliberate deviation from PSR-7, whose ``__toString()`` must not throw. It
    returns the rest of the body — all of it if nothing was read yet —
    whenever the transfer completes, error statuses such as ``401`` included,
    and throws only when the transfer failed, was
    cancelled or passed the limit below. If you must not see an exception —
    say, while turning a ``4xx`` body into your own error message — call
    :php:`getContents()` in a ``try``.
*   :php:`getContents()` and :php:`__toString()` return at most 16 MiB; past
    that they tear the transfer down and throw ``Streaming response body is
    larger than getContents() returns; read it in chunks with read()``. Use
    them for bodies known to be small and :php:`read()` for anything else.
*   ``read(0)`` returns ``''`` without driving the transfer; a negative length
    throws.
*   :php:`close()`, :php:`detach()` or dropping the body before the end removes
    the transfer from the transport and closes the connection. So does the
    signal, which is polled before the send and on every step; a signal that
    fires while the body is read throws ``RequestCancelledException``.
*   A stalled stream ends. With a total ``timeout`` (the platform value or
    :php:`withTimeout()`), it ends at that timeout, and a long stream needs a
    long timeout, as a long blocking call does. Without one (``timeout = 0``,
    the default on TYPO3 13.4 and 14.3), a stream that keeps delivering lives,
    and one whose server sends nothing for 60 seconds — no final head, no body
    bytes after it — ends with ``Streaming transfer received nothing within its
    idle limit and was aborted``. Interim ``1xx`` heads and the raw bytes after
    an unsolicited ``101 Switching Protocols`` count as nothing. Pausing
    between your own reads does not count either: what the server sent
    meanwhile is collected first. A server trickling a byte every few seconds
    after its head is not stopped in that case, exactly as on
    :php:`sendRequest()`; set a ``timeout`` for a hard ceiling. Only reading
    drives the transfer.
*   Any exception while the body is read — a failed transfer, or one from a
    signal that breaks its "must not throw" rule — closes the body and
    releases the connection at once: :php:`isReadable()` turns false and every
    further :php:`read()` throws. After such a failure :php:`eof()` stays false,
    so a loop on :php:`eof()` cannot mistake a truncated body for a complete
    one; it becomes true only when you call :php:`close()` or :php:`detach()`.
    Stop at the first exception.
*   At most 16 MiB of unread body is buffered. A single transport step that
    delivers more — typically a small compressed body that decodes to a very
    large one — fails the transfer with the message ``Streaming transfer
    aborted: one step delivered more body than the 16 MiB streaming buffer
    holds``, instead of filling memory. A step on a fast link delivers a few
    hundred kilobytes, and reading drains the buffer before the next step.
*   Redirects are not followed; a ``3xx`` response is returned as it is.
*   The body is not seekable and not writable, and its metadata is empty.

**One audit row per call, written when** :php:`sendStreaming()` **returns or
throws.** The actions are the three of :php:`sendCancellable()` above:
``http_call`` with the origin's status when the method returns, and with
``success = false`` when the call fails before that — the buffer-limit literal
above included; ``http_call_cancelled`` when the signal stops the transfer
before the method returns; ``http_call_cancelled_before_send`` when the signal
was already set on entry. A failure, a cancellation or an abandon *after* the
method returned writes no second row; the exception from :php:`read()` is how
you learn of it. The body is never logged. See
:ref:`adr-039-streaming-send-keeps-the-dns-pin`, which names the test for each
property.

.. php:interface:: StreamingHttpClientInterface

   An outbound send whose response body can be read while it arrives.
   Implemented by :php:`VaultHttpClient`. A calling interface: a minor release
   may add methods to it.

   .. php:method:: sendStreaming(RequestInterface $request, ?CancellationSignalInterface $signal = null): ResponseInterface

      Send an HTTP request and return once the origin's response head and the
      first body bytes have arrived, or the transfer has ended. The body
      advances the transfer as it is read. Runs the same guard sequence
      as :php:`sendRequest()`: scheme allowlist, host allowlist, credential
      injection, one audit row.

      Accepts no per-request transport options, for the reason given in
      :ref:`adr-037-cancellable-outbound-send`.

      When :php:`supportsStreaming()` is false the call still completes,
      blocking, and the body is complete when it is returned.

      :param RequestInterface $request: PSR-7 request.
      :param CancellationSignalInterface|null $signal: Polled before the send and on every transport step, headers and body alike.
      :returns: PSR-7 response whose body reads from the wire.
      :throws RequestCancelledException: If the signal aborted the call before it returned.
      :throws ClientExceptionInterface: If the transfer failed before it returned.
      :throws VaultException: If the scheme or host is rejected, secret retrieval fails, the transfer overran its time bound, or one step delivered more body than the 16 MiB buffer holds.

   .. php:method:: supportsStreaming(): bool

      Whether :php:`sendStreaming()` delivers the body while it arrives. The
      same answer as :php:`supportsCancellation()`: false when the inner
      client was supplied by the caller, and false without ``curl_multi_*``.

.. _api-http-pinned-addresses:

Sending to addresses you resolved yourself
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A consumer that checks a destination itself — resolve the host, vet every
address — must not let a second DNS lookup pick another address before the
connect. :php:`PinnedAddressHttpClientInterface` hands nr-vault those
addresses. nr-vault then connects to that host only at them, on
:php:`sendRequest()`, :php:`sendCancellable()` and :php:`sendStreaming()`, and
still injects the credential and writes the audit row.

.. code-block:: php
   :caption: Pinning the addresses your own check approved

   use Netresearch\NrVault\Http\AuthScheme;
   use Netresearch\NrVault\Http\PinnedAddressHttpClientInterface;
   use Netresearch\NrVault\Http\StreamingHttpClientInterface;

   // $http: the narrowed client from the "Vault HTTP client" section
   $client = $http
       ->withAuthScheme('agent_token', AuthScheme::bearer())
       ->withReason('A2A call');

   if (!$client instanceof PinnedAddressHttpClientInterface) {
       throw new \RuntimeException('nr-vault cannot pin addresses; refusing to resolve twice.');
   }

   // $addresses: what your own check resolved and approved, e.g. ['203.0.113.10']
   $client = $client->withPinnedAddresses('agent.example.com', $addresses);

   $response = $client instanceof StreamingHttpClientInterface && $client->supportsStreaming()
       ? $client->sendStreaming($request)
       : $client->sendRequest($request);

What the pin does and does not change:

*   The addresses replace nr-vault's DNS answer for that host. They pass the
    same range check as that answer: a private, loopback or metadata address
    is refused unless the host has a literal ``allowed_hosts`` entry. Your own
    check does not replace nr-vault's.
*   A transfer that cannot pin — PHP without ext-curl — is refused rather than
    resolved by the transport.
*   A ``3xx`` is returned, not followed, and nothing is retried, whatever
    ``allow_redirects`` the platform sets.
*   Requests to other hosts, and an OAuth token request, resolve as before.
*   The pin survives :php:`withAuthScheme()`, :php:`withAuthentication()`, :php:`withOAuth()`,
    :php:`withReason()`, :php:`withTimeout()` and
    :php:`withAdditionalBodyField()`, in either order. A client passed to the
    constructor is replaced by a factory-built one, as :php:`withTimeout()`
    does.
*   Behind a forward proxy the proxy resolves the origin, and the pin chooses
    nothing. This holds for every nr-vault pin.

:php:`SecureHttpClientFactory::withPinnedAddresses()` does the same for a
hardened transport without vault credentials. See
:ref:`adr-052-caller-pinned-addresses`, which names the test for each property.

.. php:interface:: PinnedAddressHttpClientInterface

   A vault HTTP client that connects to a host only at addresses the caller
   resolved. Implemented by :php:`VaultHttpClient`. A calling interface: a
   minor release may add methods to it.

   .. php:method:: withPinnedAddresses(string $host, array $addresses): static

      Return a client whose requests to ``$host`` connect only to
      ``$addresses``. The original client is unchanged; a second call for the
      same host replaces the first, a call for another host adds a pin.

      :param string $host: A host name, without scheme, port or brackets. An IP literal needs no pin and is refused.
      :param array $addresses: Bare IPv4 or IPv6 addresses (``list<string>``), at least one.
      :returns: New client instance with the pin.
      :throws InvalidArgumentException: Code ``1794317201`` for a host that is not a host name, ``1794317202`` for an entry that is not a bare IP address, ``1794317203`` for an empty list.

.. _api-oauth-token-expiry:

OAuth token expiry
~~~~~~~~~~~~~~~~~

``Netresearch\NrVault\Http\OAuth\OAuthToken`` stores the access token, token type,
expiry DateTime and optional scope. Its ``isExpired(int $buffer = 0): bool``
compares expiry with the current instant. Zero uses the original DateTime
comparison, including microseconds. Positive seconds consider the token expired
early; negative seconds give it grace. For example, a token expiring in thirty
seconds is expired with ``60`` and still valid with ``0``. A token that expired
thirty seconds ago remains valid with ``-60``.

When expiry converts to native integer timestamps, signed subtraction is bounded
before calculation, including ``PHP_INT_MIN`` and ``PHP_INT_MAX`` buffers and
representable timestamp extremes. Where native timestamp conversion raises its
range exception, the previous DateTime modification/comparison behavior remains.
DateTime's own calendar and timestamp range is unchanged. See
:ref:`adr-044-signed-oauth-expiry-buffers`.

.. _api-http-auth-scheme:

Authentication schemes
~~~~~~~~~~~~~~~~~~~~~~

:php:`AuthSchemeHttpClientInterface` is an optional calling capability
extending :php:`VaultHttpClientInterface`.
Its :php:`withAuthScheme()` replaces :php:`withAuthentication()`: an
:php:`AuthScheme` value object names the placement and carries only the
options that placement reads.
An option that the placement would ignore, or a misspelled option key, cannot
be written, and an invalid value is refused when the scheme is built, before
any secret is read.
:php:`VaultServiceInterface::http()` still declares
:php:`VaultHttpClientInterface`, so feature-detect the capability as shown in
:ref:`api-http-client`. See :ref:`adr-056-auth-scheme-value-object`.

.. php:interface:: AuthSchemeHttpClientInterface

   .. php:method:: withAuthScheme(string $secretIdentifier, AuthScheme $scheme): static

      Return an immutable clone whose requests carry the secret as the scheme
      describes.
      The audit reason, timeout, pinned addresses and additional body
      credentials carry over; an OAuth configuration does not.
      Set the audit reason with :php:`withReason()`.

      :param string $secretIdentifier: Vault identifier for the secret.
      :param AuthScheme $scheme: Placement and its options.
      :returns: New client instance with authentication configured.

.. php:class:: AuthScheme

   :php:`AuthScheme::bearer()`
      ``Authorization: Bearer <secret>``.

   :php:`AuthScheme::basicAuth(?string $usernameSecret = null)`
      ``Authorization: Basic <base64>``. Without ``$usernameSecret`` the
      secret holds ``username:password``; with it, the secret is the password
      and ``$usernameSecret`` is the Vault identifier of the username; it must
      match the identifier grammar the vault stores secrets under.
      A secret stored under an identifier outside that grammar, which a record
      created before 1.0.0 and given a value later can have, is refused here;
      :php:`withAuthentication()` still reads it until the next major release.

   :php:`AuthScheme::header(string $name = 'X-API-Key', ?string $prefix = null)`
      ``<name>: <prefix><secret>``. Use the prefix for non-Bearer
      ``Authorization: <scheme> <secret>`` schemes, e.g. ``'Key '`` for the
      TYPO3 FAL providers or ``'DeepL-Auth-Key '`` for DeepL.
      The name must be an HTTP token; the prefix must be free of control
      characters.

   :php:`AuthScheme::apiKey()`
      ``X-API-Key: <secret>``.

   :php:`AuthScheme::queryParam(string $name = 'api_key')`
      Appends ``<name>=<secret>`` to the query. The name must be non-empty
      and free of control characters.

   :php:`AuthScheme::bodyField(string $field = 'api_key')`
      Sets ``<field>`` in a form-encoded or JSON object body. The field must
      be non-empty and free of control characters.

   Each constructor throws :php:`InvalidArgumentException` for an invalid
   value. OAuth 2.0 has no scheme; use :php:`withOAuth()`.

.. _api-http-auth-examples:

.. code-block:: php
   :caption: Authentication examples

   use GuzzleHttp\Psr7\Request;
   use Netresearch\NrVault\Http\AuthScheme;

   // $http: the narrowed client from the "Vault HTTP client" section

   // Bearer authentication
   $client = $http->withAuthScheme('stripe_api_key', AuthScheme::bearer());
   $response = $client->sendRequest(
       new Request('POST', 'https://api.stripe.com/v1/charges', [], $body)
   );

   // Custom header
   $client = $http->withAuthScheme('api_token', AuthScheme::header('X-API-Key'));
   $response = $client->sendRequest(
       new Request('GET', 'https://api.example.com/data')
   );

   // Custom Authorization scheme (e.g. DeepL "Authorization: DeepL-Auth-Key <key>")
   $client = $http->withAuthScheme(
       'deepl_api_key',
       AuthScheme::header('Authorization', 'DeepL-Auth-Key '),
   );
   $response = $client->sendRequest(
       new Request('POST', 'https://api-free.deepl.com/v2/translate', [], $body)
   );

   // Basic authentication with separate credentials
   $client = $http
       ->withAuthScheme('service_password', AuthScheme::basicAuth('service_username'))
       ->withReason('Fetching secure data');
   $response = $client->sendRequest(
       new Request('GET', 'https://api.example.com/secure')
   );

   // Query parameter
   $client = $http->withAuthScheme('api_key', AuthScheme::queryParam('key'));
   $response = $client->sendRequest(
       new Request('GET', 'https://maps.example.com/geocode')
   );

.. _api-http-auth-options:

Deprecated options array
~~~~~~~~~~~~~~~~~~~~~~~~

The deprecated :php:`withAuthentication()` takes a :php:`SecretPlacement` and
an options array. Each option maps to one :php:`AuthScheme` argument:

headerName
   :php:`AuthScheme::header()` ``$name`` (for :php:`SecretPlacement::Header`, default: ``X-API-Key``).

prefix
   :php:`AuthScheme::header()` ``$prefix`` (for :php:`SecretPlacement::Header`).

queryParam
   :php:`AuthScheme::queryParam()` ``$name`` (for :php:`SecretPlacement::QueryParam`, default: ``api_key``).

bodyField
   :php:`AuthScheme::bodyField()` ``$field`` (for :php:`SecretPlacement::BodyField`, default: ``api_key``).

usernameSecret
   :php:`AuthScheme::basicAuth()` ``$usernameSecret`` (for :php:`SecretPlacement::BasicAuth`).

reason
   :php:`withReason()`.

An option that does not belong to the placement is ignored, and an unknown key
is ignored without an error. :php:`withAuthScheme()` removes both cases.

.. _api-secret-placement:

SecretPlacement enum
~~~~~~~~~~~~~~~~~~~~

placement
   Authentication placement using :php:`SecretPlacement` enum:

   -  :php:`SecretPlacement::Bearer` - Bearer token in Authorization header.
   -  :php:`SecretPlacement::BasicAuth` - HTTP Basic Authentication.
   -  :php:`SecretPlacement::Header` - Custom header value.
   -  :php:`SecretPlacement::QueryParam` - Query parameter.
   -  :php:`SecretPlacement::BodyField` - Field in request body.
   -  :php:`SecretPlacement::OAuth2` - OAuth 2.0 with automatic token refresh.
   -  :php:`SecretPlacement::ApiKey` - X-API-Key header (shorthand).

.. _api-events:

PSR-14 events
-------------

The vault dispatches events during secret operations.

.. php:namespace:: Netresearch\NrVault\Event

.. php:class:: SecretCreatedEvent

   Dispatched when a new secret is created.

   -  :php:`getIdentifier()`: The secret identifier.
   -  :php:`getSecret()`: The Secret entity.
   -  :php:`getActorUid()`: User ID who created it.

.. php:class:: SecretAccessedEvent

   Dispatched when a secret is read.

   -  :php:`getIdentifier()`: The secret identifier.
   -  :php:`getActorUid()`: User ID who accessed it.
   -  :php:`getContext()`: The secret's context.

.. php:class:: SecretRotatedEvent

   Dispatched when a secret is rotated.

   -  :php:`getIdentifier()`: The secret identifier.
   -  :php:`getNewVersion()`: The new version number.
   -  :php:`getActorUid()`: User ID who rotated it.
   -  :php:`getReason()`: The rotation reason.

.. php:class:: SecretDeletedEvent

   Dispatched when a secret is deleted.

   -  :php:`getIdentifier()`: The secret identifier.
   -  :php:`getActorUid()`: User ID who deleted it.
   -  :php:`getReason()`: The deletion reason.

.. php:class:: SecretUpdatedEvent

   Dispatched when a secret value is updated (without rotation).

   -  :php:`getIdentifier()`: The secret identifier.
   -  :php:`getNewVersion()`: The new version number.
   -  :php:`getActorUid()`: User ID who updated it.

.. php:class:: MasterKeyRotatedEvent

   Dispatched by ``vault:rotate-master-key`` after the rotation transaction has
   COMMITTED, so a listener never observes a rotation that was rolled back.

   -  :php:`getSecretsReEncrypted()`: Number of this extension's secrets re-encrypted.
   -  :php:`getForeignEnvelopesReEncrypted()`: Number of consumer-owned envelopes
      re-wrapped (:ref:`ADR-033 <adr-033-foreign-envelope-rotation>`).
   -  :php:`getActorUid()`: The acting backend user, or 0 in a CLI context.
   -  :php:`getRotatedAt()`: When the rotation completed.

   This is a notification, not a participation hook: a listener cannot re-wrap
   anything, because both master keys are gone by the time it runs. To have your
   own envelopes rotated, implement :php:`ForeignEnvelopeRotatorInterface`.

.. php:class:: AuditIntegrityAlertEvent

   Dispatched when audit verification produces a finding.

   -  :php:`getAlert()`: The alert value object.
   -  :php:`getReason()`: The stable reason code (``TABLE_RESET``,
      ``EPOCH_DOWNGRADE``, ``SINK_FAILURE``, ``NO_EXTERNAL_SINK``, …).
   -  :php:`isTamperEvidence()`: Whether this finding is evidence of tampering
      rather than an availability problem — the discriminator a pager rule
      should key on.

.. php:class:: BreakGlassActivatedEvent

   Dispatched when a break-glass window opens.

   -  :php:`getActorUid()` / :php:`getActorUsername()`: Who opened it.
   -  :php:`getReason()`: The mandatory justification.
   -  :php:`getExpiresAt()`: When the window lapses on its own.

.. php:class:: BreakGlassDeactivatedEvent

   Dispatched when a window is closed deliberately. A window that merely
   *expires* dispatches nothing — nothing runs at the moment it lapses, so
   reconstruct the closed interval from the activation event's expiry.

   -  :php:`getActorUid()` / :php:`getActorUsername()`: Who closed it.
   -  :php:`getReason()`: The closing note.
