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

package infra.security.web.session;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import infra.web.mock.MockSession;

import java.util.List;

import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextImpl;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * @author Rob Winch
 *
 */
public class HttpSessionDestroyedEventTests {

  private MockSession session;

  private HttpSessionDestroyedEvent destroyedEvent;

  @BeforeEach
  public void setUp() {
    this.session = new MockSession();
    this.session.setAttribute("notcontext", "notcontext");
    this.session.setAttribute("null", null);
    this.session.setAttribute("context", new SecurityContextImpl());
    this.destroyedEvent = new HttpSessionDestroyedEvent(this.session);
  }

  // SEC-1870
  @Test
  public void getSecurityContexts() {
    List<SecurityContext> securityContexts = this.destroyedEvent.getSecurityContexts();
    assertThat(securityContexts).hasSize(1);
    assertThat(securityContexts.get(0)).isSameAs(this.session.getAttribute("context"));
  }

  @Test
  public void getSecurityContextsMulti() {
    this.session.setAttribute("another", new SecurityContextImpl());
    List<SecurityContext> securityContexts = this.destroyedEvent.getSecurityContexts();
    assertThat(securityContexts).hasSize(2);
  }

  @Test
  public void getSecurityContextsDiffImpl() {
    this.session.setAttribute("context", mock(SecurityContext.class));
    List<SecurityContext> securityContexts = this.destroyedEvent.getSecurityContexts();
    assertThat(securityContexts).hasSize(1);
    assertThat(securityContexts.get(0)).isSameAs(this.session.getAttribute("context"));
  }

}
