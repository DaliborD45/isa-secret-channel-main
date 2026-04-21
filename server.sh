#!/bin/bash

# Tento skript skompiluje server, presunie ho do adresára 'output' a spustí ho.

# Príkaz 'set -e' zabezpečí, že skript sa okamžite ukončí, ak akýkoľvek príkaz zlyhá.
# To je dôležité, aby sme sa nepokúšali spustiť neexistujúcu binárku, ak kompilácia zlyhá.
set -e

# --- 1. Krok: Kompilácia servera ---
echo "Kompilujem server..."
# Spustíme 'make' s cieľom 'server'. Ak Makefile neexistuje alebo kompilácia zlyhá,
# skript sa tu vďaka 'set -e' ukončí.
make
echo "Kompilácia bola úspešná."

# --- 2. Krok: Príprava adresára a presun binárky ---
OUTPUT_DIR="output"
BINARY_NAME="secret"

echo "Pripravujem adresár '$OUTPUT_DIR'..."
# Vytvoríme adresár, ak neexistuje. Prepínač '-p' zabráni chybe, ak už existuje.
mkdir -p "$OUTPUT_DIR"

echo "Presúvam binárku '$BINARY_NAME' do '$OUTPUT_DIR'..."
# Presunieme skompilovanú binárku.
mv "$BINARY_NAME" "$OUTPUT_DIR/"

# --- 3. Krok: Spustenie servera z nového adresára ---
echo "Spúšťam server z adresára '$OUTPUT_DIR'..."
# Prepnutie do adresára 'output'.
cd "$OUTPUT_DIR"

# Spustíme binárku. Predpokladám, že server sa spúšťa s prepínačom -l.
# Ak je potrebný 'sudo' (napr. pre raw sockety), odkomentujte nasledujúci riadok
# a zakomentujte ten bez 'sudo'.
sudo ./"$BINARY_NAME" -l

echo "Server bol ukončený."
