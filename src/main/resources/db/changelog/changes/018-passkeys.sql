--liquibase formatted sql

--changeset sekanko:018-passkeys
--comment: Passkeys (WebAuthn) of administrators, the second factor required by /admin/**. Tables and columns as in Spring Security's user-entities-schema.sql and user-credentials-schema-postgres.sql, so JdbcPublicKeyCredentialUserEntityRepository and JdbcUserCredentialRepository work unchanged. user_entities.name is the login of the account (logins never change); user_entities.id is a random WebAuthn user handle. Added on top of Spring's schema: one entity per login and the credentials removed together with their entity (account deletion).

CREATE TABLE user_entities (
    id           varchar(1000) NOT NULL,
    name         varchar(100)  NOT NULL,
    display_name varchar(200),
    PRIMARY KEY (id),
    CONSTRAINT uq_user_entities_name UNIQUE (name)
);

CREATE TABLE user_credentials (
    credential_id                varchar(1000) NOT NULL,
    user_entity_user_id          varchar(1000) NOT NULL,
    public_key                   bytea         NOT NULL,
    signature_count              bigint,
    uv_initialized               boolean,
    backup_eligible              boolean       NOT NULL,
    authenticator_transports     varchar(1000),
    public_key_credential_type   varchar(100),
    backup_state                 boolean       NOT NULL,
    attestation_object           bytea,
    attestation_client_data_json bytea,
    created                      timestamp,
    last_used                    timestamp,
    label                        varchar(1000) NOT NULL,
    PRIMARY KEY (credential_id),
    CONSTRAINT fk_user_credentials_user_entity FOREIGN KEY (user_entity_user_id)
        REFERENCES user_entities (id) ON DELETE CASCADE
);

CREATE INDEX idx_user_credentials_user_entity ON user_credentials (user_entity_user_id);
