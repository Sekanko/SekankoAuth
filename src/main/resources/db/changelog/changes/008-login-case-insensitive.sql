--liquibase formatted sql

--changeset sekanko:008-login-case-insensitive
--comment: Logins are unique regardless of letter case ("Jan" and "jan" are the same account); the login is still stored as typed. If the precondition fails, rename the logins that differ only in letter case first: SELECT lower(login) FROM sekanko_users GROUP BY 1 HAVING count(*) > 1
--preconditions onFail:HALT
--precondition-sql-check expectedResult:0 SELECT count(*) FROM (SELECT lower(login) FROM sekanko_users GROUP BY lower(login) HAVING count(*) > 1) AS duplicates

ALTER TABLE sekanko_users
    DROP CONSTRAINT uk_sekanko_users_login;

CREATE UNIQUE INDEX uk_sekanko_users_login_lower
    ON sekanko_users (lower(login));

--rollback DROP INDEX uk_sekanko_users_login_lower;
--rollback ALTER TABLE sekanko_users ADD CONSTRAINT uk_sekanko_users_login UNIQUE (login);
