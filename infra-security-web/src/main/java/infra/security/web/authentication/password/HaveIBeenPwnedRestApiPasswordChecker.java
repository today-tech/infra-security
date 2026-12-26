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

package infra.security.web.authentication.password;

import org.jspecify.annotations.Nullable;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.restclient.RestClient;
import infra.restclient.RestClientException;
import infra.security.authentication.password.CompromisedPasswordChecker;
import infra.security.authentication.password.CompromisedPasswordDecision;
import infra.security.crypto.codec.Hex;
import infra.util.Assert;
import infra.util.StringUtils;

/**
 * Checks if the provided password was leaked by relying on
 * <a href="https://www.haveibeenpwned.com/API/v3#PwnedPasswords">Have I Been Pwned REST
 * API</a>. This implementation uses the Search by Range in order to protect the value of
 * the source password being searched for.
 *
 * @author Marcus da Coregio
 */
public final class HaveIBeenPwnedRestApiPasswordChecker implements CompromisedPasswordChecker {

  private static final String API_URL = "https://api.pwnedpasswords.com/range/";

  private static final int PREFIX_LENGTH = 5;

  private final Logger logger = LoggerFactory.getLogger(getClass());

  private RestClient restClient = RestClient.builder().baseURI(API_URL).build();

  @Override
  public CompromisedPasswordDecision check(@Nullable String password) {
    if (password == null) {
      return new CompromisedPasswordDecision(false);
    }
    byte[] hash = getSha1Digest().digest(password.getBytes(StandardCharsets.UTF_8));
    String encoded = new String(Hex.encode(hash)).toUpperCase(Locale.ROOT);
    String prefix = encoded.substring(0, PREFIX_LENGTH);
    String suffix = encoded.substring(PREFIX_LENGTH);

    List<String> passwords = getLeakedPasswordsForPrefix(prefix);
    boolean isLeaked = findLeakedPassword(passwords, suffix);
    return new CompromisedPasswordDecision(isLeaked);
  }

  /**
   * Sets the {@link RestClient} to use when making requests to Have I Been Pwned REST
   * API. By default, a {@link RestClient} with a base URL of {@link #API_URL} is used.
   *
   * @param restClient the {@link RestClient} to use
   */
  public void setRestClient(RestClient restClient) {
    Assert.notNull(restClient, "restClient is required");
    this.restClient = restClient;
  }

  private boolean findLeakedPassword(List<String> passwords, String suffix) {
    for (String pw : passwords) {
      if (pw.startsWith(suffix)) {
        return true;
      }
    }
    return false;
  }

  private List<String> getLeakedPasswordsForPrefix(String prefix) {
    try {
      String response = this.restClient.get().uri(prefix).retrieve().body(String.class);
      if (!StringUtils.hasText(response)) {
        return Collections.emptyList();
      }
      return response.lines().toList();
    }
    catch (RestClientException ex) {
      this.logger.error("Request for leaked passwords failed", ex);
      return Collections.emptyList();
    }
  }

  private static MessageDigest getSha1Digest() {
    try {
      return MessageDigest.getInstance("SHA-1");
    }
    catch (NoSuchAlgorithmException ex) {
      throw new RuntimeException(ex.getMessage());
    }
  }

}
