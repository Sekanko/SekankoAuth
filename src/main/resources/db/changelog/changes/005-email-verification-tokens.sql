--liquibase formatted sql

--changeset sekanko:005-email-verification-tokens
--comment: Single-use e-mail verification tokens; only the SHA-256 hash of a token is stored

CREATE TABLE email_verification_tokens (
    id         uuid         NOT NULL,
    user_id    uuid         NOT NULL,
    token_hash varchar(64)  NOT NULL,
    email      varchar(255) NOT NULL,
    created_at timestamptz  NOT NULL,
    expires_at timestamptz  NOT NULL,
    CONSTRAINT pk_email_verification_tokens PRIMARY KEY (id),
    CONSTRAINT uk_email_verification_tokens_hash UNIQUE (token_hash),
    CONSTRAINT fk_email_verification_tokens_user FOREIGN KEY (user_id) REFERENCES sekanko_users (id) ON DELETE CASCADE
);

CREATE INDEX ix_email_verification_tokens_user ON email_verification_tokens (user_id);

--rollback DROP TABLE email_verification_tokens;
