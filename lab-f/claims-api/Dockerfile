# ClaimDesk Partner API (Lab F): Spring Boot 3 on Java 17. Its data is in
# memory and seeded at start.
FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /src
COPY pom.xml .
RUN mvn -q -B dependency:go-offline
COPY src src
RUN mvn -q -B package -DskipTests

FROM eclipse-temurin:17-jre
WORKDIR /app
COPY --from=build /src/target/partner-api.jar /app/partner-api.jar
RUN useradd --system --no-create-home partner
USER partner
EXPOSE 5070
CMD ["java", "-XX:MaxRAMPercentage=60", "-jar", "/app/partner-api.jar"]
