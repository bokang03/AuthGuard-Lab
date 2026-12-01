FROM eclipse-temurin:21-jdk-alpine AS build
WORKDIR /src
COPY gradlew settings.gradle build.gradle ./
COPY gradle ./gradle
# Windows 에서 체크아웃하면 gradlew 가 CRLF·실행권한 없음 상태로 들어올 수 있으므로 정리
RUN sed -i 's/\r$//' gradlew && chmod +x gradlew
# 의존성 레이어를 먼저 받아 두어 소스만 바뀌면 캐시를 재사용
RUN ./gradlew --no-daemon -q dependencies > /dev/null
COPY src ./src
RUN ./gradlew --no-daemon -q bootJar -x test && ls -l build/libs

FROM eclipse-temurin:21-jre-alpine
RUN addgroup -S app && adduser -S app -G app
USER app
WORKDIR /app
COPY --from=build /src/build/libs/app.jar app.jar
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
