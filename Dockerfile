FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src

# Copy project files and restore dependencies
COPY ["Sentinel.Domain/Sentinel.Domain.csproj", "Sentinel.Domain/"]
COPY ["Sentinel.Application/Sentinel.Application.csproj", "Sentinel.Application/"]
COPY ["Sentinel.Infrastructure/Sentinel.Infrastructure.csproj", "Sentinel.Infrastructure/"]
COPY ["Sentinel.Api/Sentinel.Api.csproj", "Sentinel.Api/"]
COPY ["Sentinel.sln", "./"]

RUN dotnet restore "Sentinel.Api/Sentinel.Api.csproj"

# Copy source code and build
COPY . .
WORKDIR "/src/Sentinel.Api"
RUN dotnet publish "Sentinel.Api.csproj" -c Release -o /app/publish /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:8.0 AS final
WORKDIR /app
EXPOSE 8080
EXPOSE 8081

COPY --from=build /app/publish .
ENTRYPOINT ["dotnet", "Sentinel.Api.dll"]
