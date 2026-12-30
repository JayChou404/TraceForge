import { and, eq } from 'drizzle-orm';
import type { BetterSQLite3Database } from 'drizzle-orm/better-sqlite3';
import type { AuthStrategyType, IdentityScope } from '@traceforge/core';
import type {
  CredentialHealth,
  CredentialKey,
  CredentialMetadata,
  CredentialRecord,
  CredentialSecretPayload,
  SecretVaultAdapter,
} from '../interfaces.js';
import * as schema from '../sqlite/schema.js';
import { decryptAes256Gcm, encryptAes256Gcm, resolveOrCreateMasterKey } from './crypto.js';

export class LocalEncryptedVault implements SecretVaultAdapter {
  private readonly masterKey: Buffer;
  private readonly db: BetterSQLite3Database<typeof schema>;

  constructor(options: {
    db: BetterSQLite3Database<typeof schema>;
    vaultDir: string;
    masterKey?: string;
  }) {
    this.db = options.db;
    this.masterKey = resolveOrCreateMasterKey({
      vaultDir: options.vaultDir,
      masterKey: options.masterKey,
    });
  }

  async putCredential(
    key: CredentialKey,
    payload: CredentialSecretPayload,
  ): Promise<CredentialMetadata> {
    const now = new Date().toISOString();
    const secretKeys = Object.keys(payload.secrets).sort();
    const encryptedPayload = encryptAes256Gcm(JSON.stringify(payload), this.masterKey);

    const existing = await this.getCredential(key);
    const createdAt = existing?.createdAt ?? now;

    await this.db
      .insert(schema.vaultCredentialsTable)
      .values({
        connectorId: key.connectorId,
        scope: key.scope,
        subjectId: key.subjectId,
        strategy: payload.strategy,
        secretKeysJson: JSON.stringify(secretKeys),
        metadataJson: payload.metadata ? JSON.stringify(payload.metadata) : null,
        encryptedPayload,
        health: 'healthy',
        healthMessage: null,
        expiresAt: payload.expiresAt ?? null,
        createdAt,
        updatedAt: now,
      })
      .onConflictDoUpdate({
        target: [
          schema.vaultCredentialsTable.connectorId,
          schema.vaultCredentialsTable.scope,
          schema.vaultCredentialsTable.subjectId,
        ],
        set: {
          strategy: payload.strategy,
          secretKeysJson: JSON.stringify(secretKeys),
          metadataJson: payload.metadata ? JSON.stringify(payload.metadata) : null,
          encryptedPayload,
          health: 'healthy',
          healthMessage: null,
          expiresAt: payload.expiresAt ?? null,
          updatedAt: now,
        },
      });

    return {
      connectorId: key.connectorId,
      scope: key.scope,
      subjectId: key.subjectId,
      strategy: payload.strategy,
      secretKeys,
      metadata: payload.metadata,
      health: 'healthy',
      expiresAt: payload.expiresAt,
      createdAt,
      updatedAt: now,
    };
  }

  async getCredential(key: CredentialKey): Promise<CredentialRecord | null> {
    const rows = await this.db
      .select()
      .from(schema.vaultCredentialsTable)
      .where(
        and(
          eq(schema.vaultCredentialsTable.connectorId, key.connectorId),
          eq(schema.vaultCredentialsTable.scope, key.scope),
          eq(schema.vaultCredentialsTable.subjectId, key.subjectId),
        ),
      )
      .limit(1);
    const row = rows[0];
    if (!row) return null;

    const decrypted = decryptAes256Gcm(row.encryptedPayload, this.masterKey);
    const payload = JSON.parse(decrypted) as CredentialSecretPayload;

    return {
      connectorId: row.connectorId,
      scope: row.scope as IdentityScope,
      subjectId: row.subjectId,
      payload,
      health: row.health as CredentialHealth,
      healthMessage: row.healthMessage ?? undefined,
      createdAt: row.createdAt,
      updatedAt: row.updatedAt,
    };
  }

  async deleteCredential(key: CredentialKey): Promise<boolean> {
    const existing = await this.getCredential(key);
    if (!existing) return false;
    await this.db
      .delete(schema.vaultCredentialsTable)
      .where(
        and(
          eq(schema.vaultCredentialsTable.connectorId, key.connectorId),
          eq(schema.vaultCredentialsTable.scope, key.scope),
          eq(schema.vaultCredentialsTable.subjectId, key.subjectId),
        ),
      );
    return true;
  }

  async listMetadata(connectorId?: string): Promise<CredentialMetadata[]> {
    const query = this.db.select().from(schema.vaultCredentialsTable);
    const rows = connectorId
      ? await query.where(eq(schema.vaultCredentialsTable.connectorId, connectorId))
      : await query;

    return rows.map((row) => ({
      connectorId: row.connectorId,
      scope: row.scope as IdentityScope,
      subjectId: row.subjectId,
      strategy: row.strategy as AuthStrategyType,
      secretKeys: JSON.parse(row.secretKeysJson) as string[],
      metadata: row.metadataJson
        ? (JSON.parse(row.metadataJson) as Record<string, unknown>)
        : undefined,
      health: row.health as CredentialHealth,
      healthMessage: row.healthMessage ?? undefined,
      expiresAt: row.expiresAt ?? undefined,
      createdAt: row.createdAt,
      updatedAt: row.updatedAt,
    }));
  }

  async updateHealth(
    key: CredentialKey,
    health: CredentialHealth,
    message?: string,
    expiresAt?: string,
  ): Promise<void> {
    await this.db
      .update(schema.vaultCredentialsTable)
      .set({
        health,
        healthMessage: message ?? null,
        ...(expiresAt !== undefined ? { expiresAt } : {}),
        updatedAt: new Date().toISOString(),
      })
      .where(
        and(
          eq(schema.vaultCredentialsTable.connectorId, key.connectorId),
          eq(schema.vaultCredentialsTable.scope, key.scope),
          eq(schema.vaultCredentialsTable.subjectId, key.subjectId),
        ),
      );
  }

  async getKnownSecretValues(connectorId: string): Promise<string[]> {
    const rows = await this.db
      .select()
      .from(schema.vaultCredentialsTable)
      .where(eq(schema.vaultCredentialsTable.connectorId, connectorId));

    const values = new Set<string>();
    for (const row of rows) {
      try {
        const payload = JSON.parse(
          decryptAes256Gcm(row.encryptedPayload, this.masterKey),
        ) as CredentialSecretPayload;
        for (const val of Object.values(payload.secrets)) {
          if (typeof val === 'string' && val.length >= 8) {
            values.add(val);
          }
        }
      } catch {
        // Ignore undecryptable legacy rows
      }
    }
    return [...values];
  }

  encryptOpaque(plaintext: string): string {
    return encryptAes256Gcm(plaintext, this.masterKey);
  }

  decryptOpaque(ciphertext: string): string {
    return decryptAes256Gcm(ciphertext, this.masterKey);
  }
}
