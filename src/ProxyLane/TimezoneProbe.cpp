#include "stdafx.h"
#include "TimezoneProbe.h"
#include "TimezoneCatalog.h"
#include "../ProxyLaneHook/ProxyModule.h"
#include "../../third_party/nlohmann/json.hpp"

namespace TimezoneProbe
{
    namespace
    {
        DWORD CountryLanguage(const std::string& code)
        {
            if (code.size() != 2 || code[0] < 'A' || code[0] > 'Z' ||
                code[1] < 'A' || code[1] > 'Z') return PROXY_LANGUAGE_SYSTEM;
            // ISO 3166-1 alpha-2. Unknown and reserved codes do not select a language.
            static const char countries[] =
                " AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ "
                "CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR "
                "GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP "
                "KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT "
                "MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW "
                "SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG "
                "UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW ";
            if (!strstr(countries, (" " + code + " ").c_str())) return PROXY_LANGUAGE_SYSTEM;
            return code == "CN" ? PROXY_LANGUAGE_CHINESE : PROXY_LANGUAGE_ENGLISH;
        }

        CString IanaName(const nlohmann::json& value)
        {
            if (!value.is_string()) return {};
            const auto name = value.get<std::string>();
            if (name.size() >= 128 || name.find_first_not_of(
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/_+-") != std::string::npos)
                return {};
            return CString(CA2W(name.c_str(), CP_UTF8));
        }

        struct Response
        {
            Result result;
            std::string ip;
        };

        Response ParseResponse(const char* body, DWORD length, DWORD source)
        {
            Response response;
            try
            {
                const auto json = nlohmann::json::parse(body, body + length);
                if (!json.is_object() || (source == 0 && !json.at("success").get<bool>())) return {};
                const auto address = json.at("ip").get<std::string>();
                IN_ADDR v4;
                IN6_ADDR v6;
                if (address.find('\0') != std::string::npos) return {};
                if (ProxyInetPtonA(AF_INET, address.c_str(), &v4) == 1)
                    response.ip.assign(reinterpret_cast<const char*>(&v4), sizeof(v4));
                else if (ProxyInetPtonA(AF_INET6, address.c_str(), &v6) == 1)
                    response.ip.assign(reinterpret_cast<const char*>(&v6), sizeof(v6));
                else
                    return {};

                response.result.publicAddress = CString(address.c_str());
                auto country = json.find(source == 0 ? "country_code" : "country");
                if (country != json.end() && country->is_string())
                {
                    const auto code = country->get<std::string>();
                    response.result.language = CountryLanguage(code);
                    if (response.result.language) response.result.country = CString(code.c_str());
                }
                auto timezone = json.find("timezone");
                if (source == 0 && timezone != json.end())
                {
                    if (timezone->is_object())
                    {
                        const auto id = timezone->find("id");
                        if (id != timezone->end()) response.result.iana = IanaName(*id);
                    }
                }
                else if (timezone != json.end())
                    response.result.iana = IanaName(*timezone);
                CString key;
                if (!response.result.iana.IsEmpty())
                    TimezoneCatalog::LoadIana(CStringA(response.result.iana), response.result.zone, key);
            }
            catch (const nlohmann::json::exception&) { return {}; }
            return response;
        }
    }

    Result QueryViaProxy(const ProxyInfo& proxy, const std::vector<ProxyInfo>* chain,
        bool wantZone, bool wantLanguage, bool wantExit)
    {
        const DWORD started = GetTickCount();
        const bool chained = chain && !chain->empty();
        const ProxyInfo* route = chained ? chain->data() : &proxy;
        const int hops = chained ? static_cast<int>(chain->size()) : 1;
        Response sources[2];
        for (DWORD source = 0; source < 2; ++source)
        {
            const DWORD elapsed = GetTickCount() - started;
            if (elapsed >= 8000) break;
            char body[16384];
            DWORD length = 0;
            if (!QueryTimezoneHttps(route, hops, source, min(4000UL, 8000UL - elapsed),
                body, sizeof(body), &length)) continue;
            sources[source] = ParseResponse(body, length, source);
            if (wantExit && !sources[source].ip.empty() && !sources[source].result.iana.IsEmpty() &&
                !sources[source].result.country.IsEmpty()) return sources[source].result;
            if (!wantExit && (!wantZone || sources[source].result.zone.enabled) &&
                (!wantLanguage || sources[source].result.language)) break;
        }
        const auto& primary = sources[0];
        const auto& fallback = sources[1];
        if (wantExit) return !primary.ip.empty() ? primary.result : fallback.result;
        const auto& zoned = primary.result.zone.enabled ? primary : fallback;
        const auto& other = &zoned == &primary ? fallback : primary;
        Result result = zoned.result;
        if (!wantZone || !result.zone.enabled)
        {
            result.language = primary.result.language ? primary.result.language : fallback.result.language;
            if (!wantZone && result.language &&
                &zoned != (primary.result.language ? &primary : &fallback) && zoned.ip != other.ip)
            {
                result.zone = {};
                result.iana.Empty();
            }
        }
        else if (!result.language && !zoned.ip.empty() && zoned.ip == other.ip)
            result.language = other.result.language;
        return result;
    }
}
