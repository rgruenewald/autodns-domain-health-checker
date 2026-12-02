# Node.js version sourced from .mise.toml via build-arg; default to latest 24.x
ARG NODE_VERSION=24
FROM node:${NODE_VERSION}-alpine

# Set working directory
WORKDIR /app

# Create non-root user for security
RUN addgroup -g 1001 -S nodejs && \
    adduser -S nodejs -u 1001

# Copy package files
COPY package*.json ./

# Install dependencies
RUN npm ci --omit=dev && \
    npm cache clean --force

# Copy application files with correct ownership
COPY --chown=nodejs:nodejs src/ ./src/
COPY --chown=nodejs:nodejs dkim.config.json ./

# Copy the entrypoint
COPY --chown=root:root docker-entrypoint.sh /app/docker-entrypoint.sh
RUN chmod +x /app/docker-entrypoint.sh

# Create reports directory with correct permissions
RUN mkdir -p reports && \
    chown -R nodejs:nodejs reports && \
    chmod 755 reports

# Probe the local scheduler state, not DNS or SMTP.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=2 \
  CMD ["node", "/app/src/scheduler.js", "--healthcheck"]

# Expose no ports (runs as scheduled job)
# If adding API in future, uncomment and specify port
# EXPOSE 3000

# The entrypoint replaces itself with the scheduler.
ENTRYPOINT ["/app/docker-entrypoint.sh"]
