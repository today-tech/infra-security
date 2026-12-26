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

package infra.security.web.authentication.rememberme;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Date;
import java.util.concurrent.TimeUnit;

import infra.security.authentication.TestingAuthenticationToken;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;
import infra.web.mock.api.Cookie;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * @author Luke Taylor
 */
public class PersistentTokenBasedRememberMeServicesTests {

  private PersistentTokenBasedRememberMeServices services;

  private MockTokenRepository repo;

  @BeforeEach
  public void setUpData() throws Exception {
    this.services = new PersistentTokenBasedRememberMeServices("key",
            new AbstractRememberMeServicesTests.MockUserDetailsService(AbstractRememberMeServicesTests.joe, false),
            new InMemoryTokenRepositoryImpl());
    this.services.setCookieName("mycookiename");
    // Default to 100 days (see SEC-1081).
    this.services.setTokenValiditySeconds(100 * 24 * 60 * 60);
    this.services.afterPropertiesSet();
  }

  @Test
  public void loginIsRejectedWithWrongNumberOfCookieTokens() {
    assertThatExceptionOfType(InvalidCookieException.class)
            .isThrownBy(() -> this.services.processAutoLoginCookie(new String[] { "series", "token", "extra" },
                    new MockServerHttpExchange()));
  }

  @Test
  public void loginIsRejectedWhenNoTokenMatchingSeriesIsFound() {
    this.services = create(null);
    assertThatExceptionOfType(RememberMeAuthenticationException.class)
            .isThrownBy(() -> this.services.processAutoLoginCookie(new String[] { "series", "token" },
                    new MockServerHttpExchange()));
  }

  @Test
  public void loginIsRejectedWhenTokenIsExpired() {
    this.services = create(new PersistentRememberMeToken("joe", "series", "token",
            new Date(System.currentTimeMillis() - TimeUnit.SECONDS.toMillis(1) - 100)));
    this.services.setTokenValiditySeconds(1);
    assertThatExceptionOfType(RememberMeAuthenticationException.class)
            .isThrownBy(() -> this.services.processAutoLoginCookie(new String[] { "series", "token" },
                    new MockServerHttpExchange()));
  }

  @Test
  public void cookieTheftIsDetectedWhenSeriesAndTokenDontMatch() {
    this.services = create(new PersistentRememberMeToken("joe", "series", "wrongtoken", new Date()));
    assertThatExceptionOfType(CookieTheftException.class)
            .isThrownBy(() -> this.services.processAutoLoginCookie(new String[] { "series", "token" },
                    new MockServerHttpExchange()));
  }

  @Test
  public void successfulAutoLoginCreatesNewTokenAndCookieWithSameSeries() {
    this.services = create(new PersistentRememberMeToken("joe", "series", "token", new Date()));
    // 12 => b64 length will be 16
    this.services.setTokenLength(12);
    MockResponse response = new MockResponse();
    this.services.processAutoLoginCookie(new String[] { "series", "token" }, new MockServerHttpExchange(new MockRequest(), response));
    assertThat(this.repo.getStoredToken().getSeries()).isEqualTo("series");
    assertThat(this.repo.getStoredToken().getTokenValue()).hasSize(16);
    String[] cookie = this.services.decodeCookie(response.getCookie("mycookiename").getValue());
    assertThat(cookie[0]).isEqualTo("series");
    assertThat(cookie[1]).isEqualTo(this.repo.getStoredToken().getTokenValue());
  }

  @Test
  public void loginSuccessCreatesNewTokenAndCookieWithNewSeries() {
    this.services = create(null);
    this.services.setAlwaysRemember(true);
    this.services.setTokenLength(12);
    this.services.setSeriesLength(12);
    MockResponse response = new MockResponse();
    this.services.loginSuccess(new MockServerHttpExchange(new MockRequest(), response),
            UsernamePasswordAuthenticationToken.unauthenticated("joe", "password"));
    assertThat(this.repo.getStoredToken().getSeries()).hasSize(16);
    assertThat(this.repo.getStoredToken().getTokenValue()).hasSize(16);
    String[] cookie = this.services.decodeCookie(response.getCookie("mycookiename").getValue());
    assertThat(cookie[0]).isEqualTo(this.repo.getStoredToken().getSeries());
    assertThat(cookie[1]).isEqualTo(this.repo.getStoredToken().getTokenValue());
  }

  @Test
  public void logoutClearsUsersTokenAndCookie() {
    Cookie cookie = new Cookie("mycookiename", "somevalue");
    MockRequest request = new MockRequest();
    request.setCookies(cookie);
    MockResponse response = new MockResponse();
    this.services = create(new PersistentRememberMeToken("joe", "series", "token", new Date()));
    this.services.logout(new MockServerHttpExchange(request, response), new TestingAuthenticationToken("joe", "somepass", "SOME_AUTH"));
    Cookie returnedCookie = response.getCookie("mycookiename");
    assertThat(returnedCookie).isNotNull();
    assertThat(returnedCookie.getMaxAge()).isZero();
    this.services.logout(new MockServerHttpExchange(request, response), null);
  }

  private PersistentTokenBasedRememberMeServices create(PersistentRememberMeToken token) {
    this.repo = new MockTokenRepository(token);
    PersistentTokenBasedRememberMeServices services = new PersistentTokenBasedRememberMeServices("key",
            new AbstractRememberMeServicesTests.MockUserDetailsService(AbstractRememberMeServicesTests.joe, false),
            this.repo);
    services.setCookieName("mycookiename");
    return services;
  }

  private final class MockTokenRepository implements PersistentTokenRepository {

    private PersistentRememberMeToken storedToken;

    private MockTokenRepository(PersistentRememberMeToken token) {
      this.storedToken = token;
    }

    @Override
    public void createNewToken(PersistentRememberMeToken token) {
      this.storedToken = token;
    }

    @Override
    public void updateToken(String series, String tokenValue, Date lastUsed) {
      this.storedToken = new PersistentRememberMeToken(this.storedToken.getUsername(),
              this.storedToken.getSeries(), tokenValue, lastUsed);
    }

    @Override
    public PersistentRememberMeToken getTokenForSeries(String seriesId) {
      return this.storedToken;
    }

    @Override
    public void removeUserTokens(String username) {
    }

    PersistentRememberMeToken getStoredToken() {
      return this.storedToken;
    }

  }

}
