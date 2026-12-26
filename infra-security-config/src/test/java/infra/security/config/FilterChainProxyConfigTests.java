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

package infra.security.config;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;

import infra.context.support.ClassPathXmlApplicationContext;
import infra.security.web.DefaultSecurityFilterChain;
import infra.security.web.FilterChainProxy;
import infra.security.web.SecurityFilterChain;
import infra.security.web.authentication.UsernamePasswordAuthenticationFilter;
import infra.security.web.firewall.DefaultHttpFirewall;
import infra.security.web.util.matcher.AnyRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.test.util.ReflectionTestUtils;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.util.pattern.PathPattern;

import static infra.security.web.servlet.TestMockHttpServletRequests.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Tests {@link FilterChainProxy}.
 *
 * @author Carlos Sanchez
 * @author Ben Alex
 */
public class FilterChainProxyConfigTests {

  private ClassPathXmlApplicationContext appCtx;

  @BeforeEach
  public void loadContext() {
    System.setProperty("sec1235.pattern1", "/login");
    System.setProperty("sec1235.pattern2", "/logout");
    this.appCtx = new ClassPathXmlApplicationContext("infra/security/util/filtertest-valid.xml");
  }

  @AfterEach
  public void closeContext() {
    if (this.appCtx != null) {
      this.appCtx.close();
    }
  }

  @Test
  public void normalOperation() throws Exception {
    FilterChainProxy filterChainProxy = this.appCtx.getBean("filterChain", FilterChainProxy.class);
    doNormalOperation(filterChainProxy);
  }

  @Test
  public void normalOperationWithNewConfig() throws Exception {
    FilterChainProxy filterChainProxy = this.appCtx.getBean("newFilterChainProxy", FilterChainProxy.class);
    filterChainProxy.setFirewall(new DefaultHttpFirewall());
    checkPathAndFilterOrder(filterChainProxy);
    doNormalOperation(filterChainProxy);
  }

  @Test
  public void normalOperationWithNewConfigRegex() throws Exception {
    FilterChainProxy filterChainProxy = this.appCtx.getBean("newFilterChainProxyRegex", FilterChainProxy.class);
    filterChainProxy.setFirewall(new DefaultHttpFirewall());
    checkPathAndFilterOrder(filterChainProxy);
    doNormalOperation(filterChainProxy);
  }

  @Test
  public void normalOperationWithNewConfigNonNamespace() throws Exception {
    FilterChainProxy filterChainProxy = this.appCtx.getBean("newFilterChainProxyNonNamespace",
            FilterChainProxy.class);
    filterChainProxy.setFirewall(new DefaultHttpFirewall());
    checkPathAndFilterOrder(filterChainProxy);
    doNormalOperation(filterChainProxy);
  }

  @Test
  public void pathWithNoMatchHasNoFilters() {
    FilterChainProxy filterChainProxy = this.appCtx.getBean("newFilterChainProxyNoDefaultPath",
            FilterChainProxy.class);
    assertThat(filterChainProxy.getFilters("/nomatch")).isNull();
  }

  // SEC-1235
  @Test
  public void mixingPatternsAndPlaceholdersDoesntCauseOrderingIssues() {
    FilterChainProxy fcp = this.appCtx.getBean("sec1235FilterChainProxy", FilterChainProxy.class);
    List<SecurityFilterChain> chains = fcp.getFilterChains();
    assertThat(getPattern(chains.get(0))).isEqualTo("/login*");
    assertThat(getPattern(chains.get(1))).isEqualTo("/logout");
    assertThat(((DefaultSecurityFilterChain) chains.get(2)).getRequestMatcher())
            .isInstanceOf(AnyRequestMatcher.class);
  }

  private String getPattern(SecurityFilterChain chain) {
    RequestMatcher requestMatcher = ((DefaultSecurityFilterChain) chain).getRequestMatcher();
    return ((PathPattern) ReflectionTestUtils.getField(requestMatcher, "pattern")).getPatternString();
  }

  private void checkPathAndFilterOrder(FilterChainProxy filterChainProxy) {
    List<Filter> filters = filterChainProxy.getFilters("/foo/blah;x=1");
    assertThat(filters).hasSize(1);
    filters = filterChainProxy.getFilters("/some;x=2,y=3/other/path;z=4/blah");
    assertThat(filters).isNotNull();
    assertThat(filters).hasSize(3);
    filters = filterChainProxy.getFilters("/do/not/filter;x=7");
    assertThat(filters).isEmpty();
    filters = filterChainProxy.getFilters("/another/nonspecificmatch");
    assertThat(filters).hasSize(3);
    assertThat(filters.get(1) instanceof UsernamePasswordAuthenticationFilter).isTrue();
  }

  private void doNormalOperation(FilterChainProxy filterChainProxy) throws Exception {
    MockRequest request = get("/foo/secure/super/somefile.html").build();
    MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    filterChainProxy.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(chain).doFilter(any(ServerHttpExchange.class));
    request = get("/a/path/which/doesnt/match/any/filter.html").build();
    chain = mock(FilterChain.class);
    filterChainProxy.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(chain).doFilter(any(ServerHttpExchange.class));
  }

}
