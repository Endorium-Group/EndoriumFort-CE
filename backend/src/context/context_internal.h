#pragma once
// ─── EndoriumFort — internal header of the AppContext sources
// (src/context/*.cc) ─── NOT a public API. It carries the include set the
// former single app_context.cc had, so every split file compiles against the
// same headers.

#include <openssl/rand.h>
#include <openssl/x509.h>
#include <sys/stat.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>

#include "api_tokens.h"
#include "app_context.h"
#include "crypto.h"
#include "metrics.h"
#include "utils.h"
#ifdef _WIN32
#include <direct.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif
