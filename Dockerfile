FROM ubuntu:latest
RUN apt-get update && apt upgrade && apt install -y cowsay
COPY . /app
WORKDIR /app
