# Etapa 1: Compilación
FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY ["HyperionPadesApi.csproj", "./"]
RUN dotnet restore "HyperionPadesApi.csproj"
COPY . .
RUN dotnet publish "HyperionPadesApi.csproj" -c Release -o /app/publish /p:UseAppHost=false

# Etapa 2: Ejecución ligera
FROM mcr.microsoft.com/dotnet/aspnet:8.0 AS final
WORKDIR /app
COPY --from=build /app/publish .
# Render inyecta la variable PORT (por defecto usa 8080 o 10000)
ENV ASPNETCORE_URLS=http://+:8080
EXPOSE 8080
ENTRYPOINT ["dotnet", "HyperionPadesApi.dll"]