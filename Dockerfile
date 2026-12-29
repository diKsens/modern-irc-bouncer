FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /source
COPY . .
RUN dotnet publish src -c Release -o /app

FROM mcr.microsoft.com/dotnet/runtime:10.0
COPY --from=build /app /app
RUN mkdir /data && chown $APP_UID /data
# Kurzform für die Verwaltung: docker compose exec bouncer bouncer status
RUN printf '#!/bin/sh\nexec dotnet /app/modern-irc-bouncer.dll "$@"\n' > /usr/local/bin/bouncer && chmod 755 /usr/local/bin/bouncer
ENV MODERNIRC_CONFIG=/data/bouncer.json
USER $APP_UID
VOLUME /data
EXPOSE 6697
ENTRYPOINT ["dotnet", "/app/modern-irc-bouncer.dll"]
CMD ["/data/bouncer.json"]
