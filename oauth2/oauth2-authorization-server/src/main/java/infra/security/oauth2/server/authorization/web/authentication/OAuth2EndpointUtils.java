/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.oauth2.server.authorization.web.authentication;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.OAuth2AccessToken;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.core.endpoint.PkceParameterNames;
import infra.util.Assert;
import infra.util.LinkedMultiValueMap;
import infra.util.MultiValueMap;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;

/**
 * Utility methods for the OAuth 2.0 Protocol Endpoints.
 *
 * @author Joe Grandja
 * @author Greg Li
 */
final class OAuth2EndpointUtils {

  static final String ACCESS_TOKEN_REQUEST_ERROR_URI = "https://datatracker.ietf.org/doc/html/rfc6749#section-5.2";

  private OAuth2EndpointUtils() {
  }

  static Map<String, Object> getParametersIfMatchesAuthorizationCodeGrantRequest(ServerHttpExchange request, String... exclusions) {
    if (!matchesAuthorizationCodeGrantRequest(request)) {
      return Collections.emptyMap();
    }
    MultiValueMap<String, String> multiValueParameters = new LinkedMultiValueMap<>(request.getParameters());
    for (String exclusion : exclusions) {
      multiValueParameters.remove(exclusion);
    }

    Map<String, Object> parameters = new HashMap<>();
    for (var entry : multiValueParameters.entrySet()) {
      List<String> value = entry.getValue();
      parameters.put(entry.getKey(), value.size() == 1 ? value.get(0) : StringUtils.toStringArray(value));
    }
    return parameters;
  }

  static boolean matchesAuthorizationCodeGrantRequest(ServerHttpExchange request) {
    return AuthorizationGrantType.AUTHORIZATION_CODE.getValue()
            .equals(request.getParameter(OAuth2ParameterNames.GRANT_TYPE))
            && request.getParameter(OAuth2ParameterNames.CODE) != null;
  }

  static boolean matchesPkceTokenRequest(ServerHttpExchange request) {
    return matchesAuthorizationCodeGrantRequest(request)
            && request.getParameter(PkceParameterNames.CODE_VERIFIER) != null;
  }

  static void validateAndAddDPoPParametersIfAvailable(ServerHttpExchange request, Map<String, Object> additionalParameters) {
    final String dPoPProofHeaderName = OAuth2AccessToken.TokenType.DPOP.getValue();
    String dPoPProof = request.getHeader(dPoPProofHeaderName);
    if (StringUtils.hasText(dPoPProof)) {
      if (request.getHeaders(dPoPProofHeaderName).size() != 1) {
        throwError(OAuth2ErrorCodes.INVALID_REQUEST, dPoPProofHeaderName, ACCESS_TOKEN_REQUEST_ERROR_URI);
      }
      else {
        additionalParameters.put("dpop_proof", dPoPProof);
        additionalParameters.put("dpop_method", request.getMethodAsString());
        additionalParameters.put("dpop_target_uri", request.getRequestURL().toString());
      }
    }
  }

  static void throwError(String errorCode, String parameterName, String errorUri) {
    OAuth2Error error = new OAuth2Error(errorCode, "OAuth 2.0 Parameter: " + parameterName, errorUri);
    throw new OAuth2AuthenticationException(error);
  }

  static String normalizeUserCode(String userCode) {
    Assert.hasText(userCode, "userCode cannot be empty");
    StringBuilder sb = new StringBuilder(userCode.toUpperCase(Locale.ENGLISH).replaceAll("[^A-Z\\d]+", ""));
    Assert.isTrue(sb.length() == 8, "userCode must be exactly 8 alpha/numeric characters");
    sb.insert(4, '-');
    return sb.toString();
  }

  static boolean validateUserCode(String userCode) {
    return (userCode != null && userCode.toUpperCase(Locale.ENGLISH).replaceAll("[^A-Z\\d]+", "").length() == 8);
  }

}
