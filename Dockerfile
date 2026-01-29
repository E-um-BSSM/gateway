# 1️⃣ Build Stage
FROM eclipse-temurin:21-jdk-jammy AS build
WORKDIR /workspace/app

# Gradle Wrapper 및 공통 설정 먼저 복사
COPY gradlew .
COPY gradle gradle
COPY build.gradle ./
COPY settings.gradle ./

# 라이브러리 미리 다운로드 (Source 코드가 없어도 의존성만 미리 해결)
RUN chmod +x gradlew
RUN ./gradlew dependencies --no-daemon || true

# 2️⃣ 실제 소스 코드 복사 (이후 단계는 코드 수정 시에만 다시 실행됨)
COPY src ./src

# 빌드 및 JAR 생성 (테스트 제외)
RUN ./gradlew bootJar --no-daemon -x test

# 3️⃣ Package Stage (Runtime Stage)
FROM eclipse-temurin:21-jre-jammy
WORKDIR /app

# 빌드 단계에서 생성된 JAR 파일만 복사
COPY --from=build /workspace/app/build/libs/*.jar app.jar

EXPOSE 8080
# 컨테이너 실행 시 환경 변수가 정상적으로 주입되도록 최적화된 옵션으로 실행
ENTRYPOINT ["java", "-jar", "-Dspring.profiles.active=prod", "app.jar"]
