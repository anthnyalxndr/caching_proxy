-- Create HTTP_REQUEST_METHOD type if it doesn't exist
-- Source: https://stackoverflow.com/questions/7624919/check-if-a-user-defined-type-already-exists-in-postgresql
DO $$ BEGIN
    CREATE TYPE HTTP_REQUEST_METHOD AS ENUM ('CONNECT', 'DELETE', 'GET', 'HEAD', 'OPTIONS', 'PATCH', 'POST', 'PUT', 'TRACE');
EXCEPTION
    WHEN duplicate_object THEN null;
END $$;

-- Create cached_responses table if it doesn't exist
CREATE TABLE IF NOT EXISTS cached_responses (
    url TEXT NOT NULL UNIQUE,
    method HTTP_REQUEST_METHOD NOT NULL,
    status_code INTEGER NOT NULL CHECK (status_code >= 100 AND status_code <= 600),
    status_message TEXT NOT NULL,
    body TEXT,
    -- TODO: Decide on proper type for headers
    headers JSON NOT NULL,
    last_updated INTEGER NOT NULL,
    reference_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (url, method)
);

-- Create subresources table if it doesn't exist
-- Note: For the main resource in config.json the url and subresource_url
-- will be the same value.
CREATE TABLE IF NOT EXISTS subresources (
    url TEXT NOT NULL,
    subresource_url TEXT NOT NULL,
    method HTTP_REQUEST_METHOD NOT NULL,
    PRIMARY KEY (url, subresource_url, method)
);


-- Prevent orphaned subresources
CREATE OR REPLACE FUNCTION validate_cached_response_exists()
RETURNS TRIGGER AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM cached_responses 
        WHERE url = NEW.subresource_url AND method = NEW.method
    ) THEN
        RAISE EXCEPTION 'Cached response must exist before adding subresource dependency';
    END IF;
    
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Increment reference count when subresource dependency is added
CREATE OR REPLACE FUNCTION increment_ref_count()
RETURNS TRIGGER AS $$
BEGIN
    UPDATE cached_responses 
    SET reference_count = reference_count + 1 
    WHERE url = NEW.subresource_url AND method = NEW.method;
    
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Decrement reference count and cleanup when subresource dependency is removed
CREATE OR REPLACE FUNCTION decrement_ref_count()
RETURNS TRIGGER AS $$
BEGIN
    UPDATE cached_responses 
    SET reference_count = reference_count - 1 
    WHERE url = OLD.subresource_url AND method = OLD.method;
    
    -- Clean up responses with zero references
    DELETE FROM cached_responses 
    WHERE reference_count = 0;
    
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;

-- Create the triggers that call your functions
CREATE OR REPLACE TRIGGER validate_cached_response_exists
    BEFORE INSERT ON subresources
    FOR EACH ROW
    EXECUTE FUNCTION validate_cached_response_exists();

CREATE OR REPLACE TRIGGER increment_ref_count 
    AFTER INSERT ON subresources
    FOR EACH ROW
    EXECUTE FUNCTION increment_ref_count();

CREATE OR REPLACE TRIGGER decrement_ref_count 
    AFTER DELETE ON subresources
    FOR EACH ROW
    EXECUTE FUNCTION decrement_ref_count();

-- Add comments for documentation
COMMENT ON TABLE cached_responses IS 'Stores all cached HTTP responses with reference counting';
COMMENT ON TABLE subresources IS 'Maps config.json URLs to their subresource dependencies';

COMMENT ON COLUMN cached_responses.reference_count IS 'Number of config.json entries that use this cached response as a subresource';
COMMENT ON COLUMN subresources.url IS 'The main config.json URL that depends on the subresource';
COMMENT ON COLUMN subresources.subresource_url IS 'The URL of the dependent resource (can be same as url for main pages)';
COMMENT ON COLUMN subresources.method IS 'HTTP method used to fetch the subresource';