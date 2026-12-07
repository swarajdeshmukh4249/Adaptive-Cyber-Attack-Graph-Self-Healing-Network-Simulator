#!/bin/sh
# Runs once, on first start of the primary. The "crown jewel": a small bank
# database with synthetic customers, and the application login whose
# credential is left on the internal file server.
set -eu

psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" <<SQL
CREATE DATABASE bank;
CREATE ROLE bankapp WITH LOGIN PASSWORD '${DB_APP_PASSWORD}';
\connect bank
CREATE SCHEMA bank AUTHORIZATION bankapp;
SET ROLE bankapp;

CREATE TABLE bank.customers (
  id         serial PRIMARY KEY,
  full_name  text NOT NULL,
  email      text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE bank.accounts (
  id          serial PRIMARY KEY,
  customer_id int NOT NULL REFERENCES bank.customers(id),
  iban        text NOT NULL,
  balance     numeric(12,2) NOT NULL
);

-- Synthetic data only.
INSERT INTO bank.customers (full_name, email)
SELECT 'Customer ' || g, 'customer' || g || '@example.test' FROM generate_series(1, 500) g;
INSERT INTO bank.accounts (customer_id, iban, balance)
SELECT g, 'XX00LAB' || lpad(g::text, 10, '0'), round((random() * 50000)::numeric, 2)
FROM generate_series(1, 500) g;
SQL
