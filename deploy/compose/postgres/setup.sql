-- Runs once, when the volume of the database is empty.
CREATE ROLE packstation_owner LOGIN;
CREATE ROLE packstation LOGIN;
CREATE DATABASE packstation OWNER packstation_owner;
