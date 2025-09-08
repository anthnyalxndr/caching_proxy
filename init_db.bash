set -euo pipefail

DB_NAME="caching_proxy"
DB_USER="postgres"
DB_PASSWORD="postgres"
DB_HOST="localhost"
DB_PORT="5432"
INIT_SCRIPT="init.sql"

# Connect to database and execute init script
psql "postgresql://$DB_USER:$DB_PASSWORD@$DB_HOST:$DB_PORT/$DB_NAME" -f $INIT_SCRIPT