# Production image. Build: docker build -t sekankoauth .  (or: docker compose -f compose.prod.yaml up -d --build)

FROM eclipse-temurin:25-jdk AS build
WORKDIR /build
# dependencies first, so this layer is cached until pom.xml changes
COPY .mvn .mvn
COPY mvnw pom.xml ./
RUN sh mvnw -q dependency:go-offline
COPY src src
RUN sh mvnw -q -DskipTests package && mv target/SekankoAuth-*.jar app.jar

FROM eclipse-temurin:25-jre
RUN useradd --system --uid 10001 --no-create-home sekanko \
    && mkdir -p /var/log/sekankoauth \
    && chown sekanko /var/log/sekankoauth
WORKDIR /app
COPY --from=build /build/app.jar app.jar
USER sekanko

ENV SPRING_PROFILES_ACTIVE=prod \
    JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75"
EXPOSE 8080
# the JRE image has no curl/wget: plain TCP from bash
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8080 && printf 'GET /actuator/health HTTP/1.0\\r\\n\\r\\n' >&3 && head -n 1 <&3 | grep -q ' 200'"]
ENTRYPOINT ["java", "-jar", "app.jar"]
