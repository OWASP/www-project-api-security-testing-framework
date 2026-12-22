# Build stage: compile and package the fat JAR (tests run in CI, not here).
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY pom.xml .
COPY src ./src
RUN mvn --batch-mode --no-transfer-progress package -DskipTests \
 && cp "$(ls target/api-security-testing-framework-*.jar | grep -v '/original-' | head -n 1)" /astf.jar

# Runtime stage: JRE only, non-root. Reports are written to /work, so mount a
# directory there. A bind mount keeps the host user's ownership, so run as that user or the report
# cannot be written:
#   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" <image> -u https://api.example.com -f HTML -o report.html
FROM eclipse-temurin:21-jre
RUN useradd --system --uid 10001 --create-home astf && mkdir /work && chown astf /work
COPY --from=build /astf.jar /opt/astf/astf.jar
USER astf
WORKDIR /work
ENTRYPOINT ["java", "-jar", "/opt/astf/astf.jar"]
