--liquibase formatted sql

--changeset sekanko:009-password-reset-tokens
--comment: Single-use password reset tokens; only the SHA-256 hash of a token is stored

CREATE TABLE password_reset_tokens (
    id         uuid        NOT NULL,
    user_id    uuid        NOT NULL,
    token_hash varchar(64) NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CONSTRAINT pk_password_reset_tokens PRIMARY KEY (id),
    CONSTRAINT uk_password_reset_tokens_hash UNIQUE (token_hash),
    CONSTRAINT fk_password_reset_tokens_user FOREIGN KEY (user_id) REFERENCES sekanko_users (id) ON DELETE CASCADE
);

CREATE INDEX ix_password_reset_tokens_user ON password_reset_tokens (user_id);

--rollback DROP TABLE password_reset_tokens;
