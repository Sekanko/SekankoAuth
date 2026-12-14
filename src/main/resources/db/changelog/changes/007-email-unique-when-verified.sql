--liquibase formatted sql

--changeset sekanko:007-email-unique-when-verified
--comment: An unverified address no longer blocks its real owner: only verified addresses are unique. Whoever confirms an address first keeps it (the application then removes it from the other, unverified accounts).

ALTER TABLE sekanko_users
    DROP CONSTRAINT uk_sekanko_users_email;

CREATE UNIQUE INDEX uk_sekanko_users_verified_email
    ON sekanko_users (email)
    WHERE email_verified;

CREATE INDEX ix_sekanko_users_email
    ON sekanko_users (email);

--rollback DROP INDEX ix_sekanko_users_email;
--rollback DROP INDEX uk_sekanko_users_verified_email;
--rollback ALTER TABLE sekanko_users ADD CONSTRAINT uk_sekanko_users_email UNIQUE (email);
