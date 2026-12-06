module.exports = {
    apps: [
        {
            name: 'vip_web',
            script: 'app.js',
            cwd: __dirname,
            instances: 1,
            exec_mode: 'fork',
            out_file: './logs/pm2-out.log',
            error_file: './logs/pm2-error.log',
            log_date_format: 'YYYY-MM-DD HH:mm:ss',
            autorestart: true,
            watch: false,
            max_memory_restart: '500M',
            env: {
                NODE_ENV: 'production',
                PORT: 3000
            }
        }
    ]
};
