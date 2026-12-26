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

package infra.security.config.http;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mock;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import infra.context.ConfigurableApplicationContext;
import infra.security.config.util.InMemoryXmlApplicationContext;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.web.Filter;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.verify;

/**
 * @author Rob Winch
 */
public class NamespaceHttpBasicTests {

  @Mock
  Method method;

  MockRequest request;

  MockResponse response;

  MockFilterChain chain;

  ConfigurableApplicationContext context;

  Filter infraSecurityFilterChain;

  @BeforeEach
  public void setup() {
    this.request = new MockRequest("GET", "");
    this.request.setMethod("GET");
    this.response = new MockResponse();
    this.chain = new MockFilterChain();
  }

  @AfterEach
  public void teardown() {
    if (this.context != null) {
      this.context.close();
    }
  }

  // gh-3296
  @Test
  public void httpBasicWithPasswordEncoder() throws Exception {
    loadContext("""
            <http>
            	<intercept-url pattern="/**" access="hasRole('USER')" />
            	<http-basic />
            </http>
            
            <authentication-manager id="authenticationManager">
            	<authentication-provider>
            		<password-encoder ref="passwordEncoder" />
            		<user-service>
            			<user name="user" password="$2a$10$Zk1MxFEt7YYji4Ccy9xlfuewWzUMsmHZfy4UcCmNKVV6z5i/JNGJW" authorities="ROLE_USER"/>
            		</user-service>
            	</authentication-provider>
            </authentication-manager>
            <b:bean id="passwordEncoder"
            	class="infra.security.crypto.bcrypt.BCryptPasswordEncoder" />""");
    this.request.addHeader("Authorization",
            "Basic " + Base64.getEncoder().encodeToString("user:test".getBytes(StandardCharsets.UTF_8)));
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(200);
  }

  @Test
  public void httpBasicCustomSecurityContextHolderStrategy() throws Exception {
    loadContext("<http auto-config=\"true\" use-expressions=\"false\" security-context-holder-strategy-ref=\"ref\" use-authorization-manager=\"false\"/>\n"
            + "<authentication-manager id=\"authenticationManager\">\n"
            + "	<authentication-provider>\n"
            + "		<user-service>\n"
            + "			<user name=\"user\" password=\"{noop}test\" authorities=\"ROLE_USER\"/>\n"
            + "		</user-service>\n"
            + "	</authentication-provider>\n"
            + "</authentication-manager>\n"
            + "<b:bean id=\"ref\" class=\"org.mockito.Mockito\" factory-method=\"spy\">\n" +
            "	<b:constructor-arg>\n" +
            "		<b:bean class=\"infra.security.config.MockSecurityContextHolderStrategy\"/>\n" +
            "	</b:constructor-arg>\n" +
            "</b:bean>");
    this.request.addHeader("Authorization",
            "Basic " + Base64.getEncoder().encodeToString("user:test".getBytes(StandardCharsets.UTF_8)));
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(200);
    verify(this.context.getBean(SecurityContextHolderStrategy.class), atLeastOnce()).getContext();
  }

  // gh-4220
  @Test
  public void httpBasicUnauthorizedOnDefault() throws Exception {
    loadContext("""
            <http>
            	<intercept-url pattern="/**" access="hasRole('USER')" />
            	<http-basic />
            </http>
            
            <authentication-manager />""");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(401);
    assertThat(this.response.getHeader("WWW-Authenticate")).isEqualTo("Basic realm=\"Realm\", charset=\"UTF-8\"");
  }

  private void loadContext(String context) {
    this.context = new InMemoryXmlApplicationContext(context);
    this.infraSecurityFilterChain = this.context.getBean("infraSecurityFilterChain", Filter.class);
  }

}
