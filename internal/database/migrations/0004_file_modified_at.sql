-- When the file was last changed on the uploader's computer, as given by the uploader. Null: not known.
ALTER TABLE submissions ADD COLUMN file_modified_at timestamptz;
