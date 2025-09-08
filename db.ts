import { Client } from 'pg'

class Db {
    private client: Client;

    constructor() {
        this.client = new Client({
            user: 'ata',
            password: 'ZLNngu2fzQ7M3WQ-Ay.t_AvF',
            host: 'localhost',
            port: 5432,
            database: 'caching_proxy',
        });
    }

    async query(query: string) {
        return await this.client.query(query);
    }

    async destruct() {
        try {
            await new Promise(res => { res(this.client.end() ) });
        } catch (e) {
            console.error(e);
        }
    }
}