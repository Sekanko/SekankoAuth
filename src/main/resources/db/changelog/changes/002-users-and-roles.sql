--liquibase formatted sql

--changeset sekanko:002-users-and-roles
--comment: Tables for SekankoUser, Role and the user_roles join table
--preconditions onFail:MARK_RAN
--precondition-sql-check expectedResult:0 SELECT count(*) FROM information_schema.tables WHERE table_name = 'sekanko_users'

CREATE TABLE roles (
    id   uuid         NOT NULL,
    name varchar(255) NOT NULL,
    CONSTRAINT pk_roles PRIMARY KEY (id),
    CONSTRAINT uk_roles_name UNIQUE (name)
);

CREATE TABLE sekanko_users (
    id             uuid         NOT NULL,
    email          varchar(255),
    email_verified boolean      NOT NULL DEFAULT false,
    login          varchar(255) NOT NULL,
    password       varchar(255),
    username       varchar(255) NOT NULL,
    discord_id     varchar(255),
    nickname       varchar(255),
    avatar_url     varchar(255),
    enabled        boolean      NOT NULL DEFAULT true,
    CONSTRAINT pk_sekanko_users PRIMARY KEY (id),
    CONSTRAINT uk_sekanko_users_email UNIQUE (email),
    CONSTRAINT uk_sekanko_users_login UNIQUE (login),
    CONSTRAINT uk_sekanko_users_username UNIQUE (username),
    CONSTRAINT uk_sekanko_users_discord_id UNIQUE (discord_id)
);

CREATE TABLE user_roles (
    user_id uuid NOT NULL,
    role_id uuid NOT NULL,
    CONSTRAINT pk_user_roles PRIMARY KEY (user_id, role_id),
    CONSTRAINT fk_user_roles_user FOREIGN KEY (user_id) REFERENCES sekanko_users (id) ON DELETE CASCADE,
    CONSTRAINT fk_user_roles_role FOREIGN KEY (role_id) REFERENCES roles (id)
);

--rollback DROP TABLE user_roles;
--rollback DROP TABLE sekanko_users;
--rollback DROP TABLE roles;
