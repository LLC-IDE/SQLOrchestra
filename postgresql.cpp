#include "analysis.hpp"
#include <libpq-fe.h>
#include <memory>
#include <stdexcept>
#include <cstdlib>
Record inspect_postgresql(const std::string& service){
 if(service.empty() || service.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")!=std::string::npos) throw std::runtime_error("invalid service name");
 const char* keys[]={"service","connect_timeout",nullptr}; const char* vals[]={service.c_str(),"5",nullptr};
 std::unique_ptr<PGconn,decltype(&PQfinish)> c(PQconnectdbParams(keys,vals,0),PQfinish);
 if(!c || PQstatus(c.get())!=CONNECTION_OK) throw std::runtime_error("PostgreSQL connection failed; check service configuration and credentials");
 std::unique_ptr<PGresult,decltype(&PQclear)> q(PQexec(c.get(),"SELECT version(), current_setting('server_version')"),PQclear);
 if(!q || PQresultStatus(q.get())!=PGRES_TUPLES_OK || PQntuples(q.get())!=1 || PQgetisnull(q.get(),0,0)||PQgetisnull(q.get(),0,1)) throw std::runtime_error("metadata query failed");
 std::string banner=PQgetvalue(q.get(),0,0), version=PQgetvalue(q.get(),0,1), product="Unknown";
 if(banner.starts_with("PostgreSQL ")) product="PostgreSQL";
 else if(banner.starts_with("CockroachDB ")){product="CockroachDB";version="Unknown";}
 auto r=identify(service,product,version); r.raw=banner; r.source="authenticated_sql_metadata"; r.confidence=r.product=="Unknown"?"unknown":"verified"; r.tls=PQsslInUse(c.get())?"yes":"no"; r.auth="unknown"; return r;
}
