"""TeatroDigitale: API REST (FastAPI) e pubblicazione dell'interfaccia web."""

import sqlite3
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from app import database
from app.database import get_db
from app.modelli import (
    LOCANDINE_PER_GENERE,
    Credenziali,
    NuovaPrenotazione,
    NuovaRecensione,
    NuovaReplica,
    NuovoSpettacolo,
    Registrazione,
)
from app.repository import (
    PrenotazioneRepository,
    ReplicaRepository,
    SalaRepository,
    SpettacoloRepository,
    UtenteRepository,
)
from app.servizi import ErroreRegola, ServizioBiglietteria
from app.sicurezza import (
    azzera_tentativi,
    controlla_tentativi,
    crea_sessione,
    hash_password,
    registra_fallimento,
    solo_amministratore,
    utente_corrente,
    verifica_password,
)


@asynccontextmanager
async def avvio(app: FastAPI):
    database.inizializza()
    yield


app = FastAPI(
    title="TeatroDigitale API",
    version="2.0",
    description="API della piattaforma digitale del Teatro Civico di Borgo San Giacomo (ente simulato).",
    lifespan=avvio,
)


@app.exception_handler(ErroreRegola)
def gestisci_errore(request: Request, errore: ErroreRegola):
    return JSONResponse(status_code=errore.codice_http, content={"detail": errore.messaggio})


@app.exception_handler(RequestValidationError)
def gestisci_dati_non_validi(request: Request, errore: RequestValidationError):
    campi = sorted({str(e["loc"][-1]) for e in errore.errors()})
    return JSONResponse(status_code=422, content={"detail": "Controlla questi campi: " + ", ".join(campi)})


# ---------------------------------------------------------------- Accesso
@app.post("/api/registrazione", status_code=201, tags=["Accesso"])
def registrazione(dati: Registrazione, con=Depends(get_db)):
    utenti = UtenteRepository(con)
    if utenti.cerca_per_email(dati.email):
        raise HTTPException(409, "Questa email è già registrata")
    try:
        nuovo_id = utenti.crea(dati.email, dati.nome, dati.cognome, hash_password(dati.password))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Questa email è già registrata")
    return {"id": nuovo_id}


@app.post("/api/login", tags=["Accesso"])
def login(cred: Credenziali, con=Depends(get_db)):
    chiave = cred.email.strip().lower()
    controlla_tentativi(chiave)
    utente = UtenteRepository(con).cerca_per_email(cred.email)
    if utente is None or not verifica_password(cred.password, utente["password_hash"]):
        registra_fallimento(chiave)
        raise HTTPException(401, "Email o password non corretti")
    azzera_tentativi(chiave)
    token = crea_sessione(con, utente["id"])
    return {
        "token": token,
        "utente": {k: utente[k] for k in ("id", "nome", "cognome", "email", "ruolo")},
    }


@app.post("/api/logout", status_code=204, tags=["Accesso"])
def logout(utente=Depends(utente_corrente), con=Depends(get_db)):
    # Elimina solo la sessione del dispositivo corrente
    con.execute("DELETE FROM sessione WHERE token = ?", (utente["token"],))
    con.commit()


@app.get("/api/me", tags=["Accesso"])
def profilo(utente=Depends(utente_corrente)):
    return {k: utente[k] for k in ("id", "nome", "cognome", "email", "ruolo")}


# ---------------------------------------------------------------- Sale e Spettacoli
@app.get("/api/sale", tags=["Cartellone"])
def elenco_sale(con=Depends(get_db)):
    return SalaRepository(con).elenca()


@app.get("/api/spettacoli", tags=["Cartellone"])
def elenco_spettacoli(q: str = "", genere: str = "", sala: str = "", con=Depends(get_db)):
    return SpettacoloRepository(con).cerca(q.strip(), genere.strip(), sala.strip())


@app.get("/api/spettacoli/{spettacolo_id}", tags=["Cartellone"])
def dettaglio_spettacolo(spettacolo_id: int, con=Depends(get_db)):
    sp = SpettacoloRepository(con).leggi(spettacolo_id)
    if sp is None:
        raise HTTPException(404, "Spettacolo non trovato")
    return sp


@app.post("/api/spettacoli", status_code=201, tags=["Cartellone"])
def nuovo_spettacolo(dati: NuovoSpettacolo, con=Depends(get_db), admin=Depends(solo_amministratore)):
    payload = dati.model_dump()
    if not payload["locandina"]:
        payload["locandina"] = LOCANDINE_PER_GENERE[payload["genere"]]
    payload["codice"] = payload["codice"].upper()
    try:
        nuovo_id = SpettacoloRepository(con).crea(payload)
        return SpettacoloRepository(con).leggi(nuovo_id)
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Codice spettacolo già presente in cartellone")


# ---------------------------------------------------------------- Repliche e mappa sala
@app.get("/api/repliche", tags=["Repliche"])
def elenco_repliche(genere: str = "", sala: str = "", spettacolo_id: int | None = None, con=Depends(get_db)):
    return ReplicaRepository(con).elenca_future(genere.strip(), sala.strip(), spettacolo_id)


@app.get("/api/repliche/{replica_id}/posti", tags=["Repliche"])
def mappa_posti(replica_id: int, con=Depends(get_db)):
    mappa = ReplicaRepository(con).mappa_posti(replica_id)
    if mappa is None:
        raise HTTPException(404, "Replica non trovata")
    return mappa


@app.post("/api/repliche", status_code=201, tags=["Repliche"])
def nuova_replica(dati: NuovaReplica, con=Depends(get_db), admin=Depends(solo_amministratore)):
    return ServizioBiglietteria(con).crea_replica(dati.model_dump())


@app.delete("/api/repliche/{replica_id}", status_code=204, tags=["Repliche"])
def annulla_replica(replica_id: int, con=Depends(get_db), admin=Depends(solo_amministratore)):
    ServizioBiglietteria(con).annulla_replica(replica_id)


@app.get("/api/repliche/{replica_id}/prenotazioni", tags=["Repliche"])
def prenotati_replica(replica_id: int, con=Depends(get_db), admin=Depends(solo_amministratore)):
    return PrenotazioneRepository(con).della_replica(replica_id)


# ---------------------------------------------------------------- Biglietti e recensioni
@app.post("/api/prenotazioni", status_code=201, tags=["Biglietteria"])
def prenota(dati: NuovaPrenotazione, utente=Depends(utente_corrente), con=Depends(get_db)):
    nuovo_id = ServizioBiglietteria(con).prenota(utente["id"], dati.replica_id, dati.posti, dati.tariffa)
    return PrenotazioneRepository(con).leggi(nuovo_id)


@app.get("/api/prenotazioni/mie", tags=["Biglietteria"])
def mie_prenotazioni(utente=Depends(utente_corrente), con=Depends(get_db)):
    return PrenotazioneRepository(con).dell_utente(utente["id"])


@app.delete("/api/prenotazioni/{prenotazione_id}", status_code=204, tags=["Biglietteria"])
def annulla(prenotazione_id: int, utente=Depends(utente_corrente), con=Depends(get_db)):
    ServizioBiglietteria(con).annulla_prenotazione(utente["id"], prenotazione_id)


@app.post("/api/prenotazioni/{prenotazione_id}/presenza", tags=["Biglietteria"])
def registra_presenza(prenotazione_id: int, con=Depends(get_db), admin=Depends(solo_amministratore)):
    ServizioBiglietteria(con).registra_presenza(prenotazione_id)
    return PrenotazioneRepository(con).leggi(prenotazione_id)


@app.post("/api/checkin/{codice_biglietto}", tags=["Biglietteria"])
def checkin_codice(codice_biglietto: str, con=Depends(get_db), admin=Depends(solo_amministratore)):
    return ServizioBiglietteria(con).registra_presenza_da_codice(codice_biglietto)


@app.post("/api/recensioni", status_code=201, tags=["Biglietteria"])
def crea_recensione(dati: NuovaRecensione, utente=Depends(utente_corrente), con=Depends(get_db)):
    nuovo_id = ServizioBiglietteria(con).lascia_recensione(
        utente["id"], dati.prenotazione_id, dati.voto, dati.commento
    )
    return {"id": nuovo_id}


# ---------------------------------------------------------------- Dashboard
@app.get("/api/dashboard", tags=["Dashboard"])
def dashboard(con=Depends(get_db), admin=Depends(solo_amministratore)):
    return PrenotazioneRepository(con).statistiche()


# Le pagine web statiche sono servite dallo stesso server FastAPI
app.mount("/", StaticFiles(directory=Path(__file__).parent.parent / "static", html=True), name="sito")
