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

package infra.security.web.authentication.www;

import org.junit.jupiter.api.Test;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;
import infra.util.StringUtils;

import java.util.Map;

import infra.security.authentication.DisabledException;
import infra.security.test.web.CodecTestUtils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests {@link DigestAuthenticationEntryPoint}.
 *
 * @author Ben Alex
 */
public class DigestAuthenticationEntryPointTests {

  private void checkNonceValid(String nonce) {
    // Check the nonce seems to be generated correctly
    // format of nonce is:
    // base64(expirationTime + ":" + md5Hex(expirationTime + ":" + key))
    assertThat(CodecTestUtils.isBase64(nonce.getBytes())).isTrue();
    String decodedNonce = CodecTestUtils.decodeBase64(nonce);
    String[] nonceTokens = StringUtils.delimitedListToStringArray(decodedNonce, ":");
    assertThat(nonceTokens).hasSize(2);
    String expectedNonceSignature = CodecTestUtils.md5Hex(nonceTokens[0] + ":" + "key");
    assertThat(nonceTokens[1]).isEqualTo(expectedNonceSignature);
  }

  @Test
  public void testDetectsMissingKey() throws Exception {
    DigestAuthenticationEntryPoint ep = new DigestAuthenticationEntryPoint();
    ep.setRealmName("realm");
    assertThatIllegalArgumentException().isThrownBy(ep::afterPropertiesSet).withMessage("key must be specified");
  }

  @Test
  public void testDetectsMissingRealmName() throws Exception {
    DigestAuthenticationEntryPoint ep = new DigestAuthenticationEntryPoint();
    ep.setKey("dcdc");
    ep.setNonceValiditySeconds(12);
    assertThatIllegalArgumentException().isThrownBy(ep::afterPropertiesSet)
            .withMessage("realmName must be specified");
  }

  @Test
  public void testGettersSetters() {
    DigestAuthenticationEntryPoint ep = new DigestAuthenticationEntryPoint();
    assertThat(ep.getNonceValiditySeconds()).isEqualTo(300); // 5 mins default
    ep.setRealmName("realm");
    assertThat(ep.getRealmName()).isEqualTo("realm");
    ep.setKey("dcdc");
    assertThat(ep.getKey()).isEqualTo("dcdc");
    ep.setNonceValiditySeconds(12);
    assertThat(ep.getNonceValiditySeconds()).isEqualTo(12);
  }

  @Test
  public void testNormalOperation() throws Exception {
    DigestAuthenticationEntryPoint ep = new DigestAuthenticationEntryPoint();
    ep.setRealmName("hello");
    ep.setKey("key");
    MockRequest request = new MockRequest();
    request.setRequestURI("/some_path");
    MockResponse response = new MockResponse();
    ep.afterPropertiesSet();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    ep.commence(context, new DisabledException("foobar"));
    context.flush();
    // Check response is properly formed
    assertThat(response.getStatus()).isEqualTo(401);
    assertThat(response.getHeader("WWW-Authenticate").toString()).startsWith("Digest ");
    // Break up response header
    String header = response.getHeader("WWW-Authenticate").toString().substring(7);
    String[] headerEntries = StringUtils.commaDelimitedListToStringArray(header);
    Map<String, String> headerMap = DigestAuthUtils.splitEachArrayElementAndCreateMap(headerEntries, "=", "\"");
    assertThat(headerMap).containsEntry("realm", "hello");
    assertThat(headerMap).containsEntry("qop", "auth");
    assertThat(headerMap.get("stale")).isNull();
    checkNonceValid(headerMap.get("nonce"));
  }

  @Test
  public void testOperationIfDueToStaleNonce() throws Exception {
    DigestAuthenticationEntryPoint ep = new DigestAuthenticationEntryPoint();
    ep.setRealmName("hello");
    ep.setKey("key");
    MockRequest request = new MockRequest();
    request.setRequestURI("/some_path");
    MockResponse response = new MockResponse();
    ep.afterPropertiesSet();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    ep.commence(context, new NonceExpiredException("expired nonce"));
    context.flush();
    // Check response is properly formed
    assertThat(response.getStatus()).isEqualTo(401);
    assertThat(response.getHeader("WWW-Authenticate").toString()).startsWith("Digest ");
    // Break up response header
    String header = response.getHeader("WWW-Authenticate").toString().substring(7);
    String[] headerEntries = StringUtils.commaDelimitedListToStringArray(header);
    Map<String, String> headerMap = DigestAuthUtils.splitEachArrayElementAndCreateMap(headerEntries, "=", "\"");
    assertThat(headerMap).containsEntry("realm", "hello");
    assertThat(headerMap).containsEntry("qop", "auth");
    assertThat(headerMap).containsEntry("stale", "true");
    checkNonceValid(headerMap.get("nonce"));
  }

}
