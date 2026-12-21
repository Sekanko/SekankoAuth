--liquibase formatted sql

--changeset sekanko:004-email-lowercase
--comment: E-mails are stored trimmed and lower-cased; enforce it at DB level

UPDATE sekanko_users
SET email = lower(btrim(email))
WHERE email IS NOT NULL
  AND email <> lower(btrim(email));

ALTER TABLE sekanko_users
    ADD CONSTRAINT ck_sekanko_users_email_lowercase
        CHECK (email = lower(btrim(email)));

--rollback ALTER TABLE sekanko_users DROP CONSTRAINT ck_sekanko_users_email_lowercase;
