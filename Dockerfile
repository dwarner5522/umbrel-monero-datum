# Monero solo mining stratum server and dashboard for umbrelOS.
# Debian trixie and not bookworm: its OpenSSL has the Keccak hash that Monero uses.

FROM python:3.12-slim-trixie AS build

RUN apt-get update \
	&& apt-get install -y --no-install-recommends build-essential ca-certificates cmake git \
	&& rm -rf /var/lib/apt/lists/*

# RandomX v1.2.3, the version monerod v0.18.5.5 is built with, to check the miners' shares
ARG RANDOMX_COMMIT=12f2c2ffe2108d6cf54c391fee33c8bc3646cdab
WORKDIR /src/randomx
RUN git init -q . \
	&& git fetch -q --depth 1 https://github.com/tevador/RandomX.git "${RANDOMX_COMMIT}" \
	&& git checkout -q FETCH_HEAD \
	&& test "$(git rev-parse HEAD)" = "${RANDOMX_COMMIT}" \
	# ARCH stays at its default (no -march=native): the image must run on other CPUs of the same kind
	&& cmake -B build -DBUILD_SHARED_LIBS=ON -DCMAKE_BUILD_TYPE=Release \
	&& cmake --build build --target randomx -j "$(nproc)" \
	&& install -D -m 0644 build/librandomx.so /out/librandomx.so \
	&& strip --strip-unneeded /out/librandomx.so

# The tests check a real Mainnet block's proof of work with this library
COPY server /app/server
COPY tests /app/tests
RUN cd /app && RANDOMX_LIB=/out/librandomx.so REQUIRE_FAST_KECCAK=1 python3 -m unittest discover -s tests

FROM python:3.12-slim-trixie

RUN apt-get update \
	&& apt-get install -y --no-install-recommends libstdc++6 \
	&& rm -rf /var/lib/apt/lists/*

COPY --from=build /out/librandomx.so /usr/local/lib/librandomx.so
COPY server /app

ENV RANDOMX_LIB=/usr/local/lib/librandomx.so \
	PYTHONUNBUFFERED=1 \
	PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
USER 1000:1000
EXPOSE 3000 3361
VOLUME /data

CMD ["python3", "server.py"]
