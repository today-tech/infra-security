/*
 * Copyright 2026 - 2027 the TODAY authors.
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

package infra.security.config.annotation.web.configurers.oauth2.server.authorization;

import com.jayway.jsonpath.JsonPath;

import java.util.List;

import infra.http.HttpHeaders;
import infra.security.oauth2.server.authorization.OAuth2AuthorizationServerMetadataClaimNames;
import infra.test.web.mock.ResultMatcher;

import static org.assertj.core.api.Assertions.assertThat;

final class AuthorizationServerResultMatchers {

  private AuthorizationServerResultMatchers() {
  }

  static ResultMatcher noCaching() {
    return result -> {
      var response = result.getResponse();
      assertThat(response.getHeader(HttpHeaders.CACHE_CONTROL)).as(HttpHeaders.CACHE_CONTROL).contains("no-store");
      assertThat(response.getHeader(HttpHeaders.PRAGMA)).as(HttpHeaders.PRAGMA).contains("no-cache");
    };
  }

  static ResultMatcher supportedScopes(String... scopes) {
    return result -> {
      String content = result.getResponse().getContentAsString();
      List<String> supported = JsonPath.read(content, OAuth2AuthorizationServerMetadataClaimNames.SCOPES_SUPPORTED);
      assertThat(supported).as(OAuth2AuthorizationServerMetadataClaimNames.SCOPES_SUPPORTED).contains(scopes);
    };
  }

}
