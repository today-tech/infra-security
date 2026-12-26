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

package infra.gradle.convention;


import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

import org.gradle.api.Project;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
public class UtilsTest {
	@Mock
	Project project;
	@Mock
	Project rootProject;

	@Test
	public void getProjectName() {
		when(project.getRootProject()).thenReturn(rootProject);
		when(rootProject.getName()).thenReturn("spring-security");

		assertThat(Utils.getProjectName(project)).isEqualTo("spring-security");
	}

	@Test
	public void getProjectNameWhenEndsWithBuildThenStrippedOut() {
		when(project.getRootProject()).thenReturn(rootProject);
		when(rootProject.getName()).thenReturn("spring-security-build");

		assertThat(Utils.getProjectName(project)).isEqualTo("spring-security");
	}

	@Test
	public void isSnapshotValidWithDot() {
		when(project.getVersion()).thenReturn("1.0.0.BUILD-SNAPSHOT");

		assertThat(Utils.isSnapshot(project)).isTrue();
	}

	@Test
	public void isSnapshotValidWithNoBuild() {
		when(project.getVersion()).thenReturn("1.0.0-SNAPSHOT");

		assertThat(Utils.isSnapshot(project)).isTrue();
	}

	@Test
	public void isSnapshotValidWithDash() {
		when(project.getVersion()).thenReturn("Theme-BUILD-SNAPSHOT");

		assertThat(Utils.isSnapshot(project)).isTrue();
	}

	@Test
	public void isSnapshotInvalid() {
		when(project.getVersion()).thenReturn("1.0.0.SNAPSHOT");

		assertThat(Utils.isSnapshot(project)).isFalse();
	}

	@Test
	public void isMilestoneValidWithDot() {
		when(project.getVersion()).thenReturn("1.0.0.M1");

		assertThat(Utils.isMilestone(project)).isTrue();
	}

	@Test
	public void isMilestoneValidWithDash() {
		when(project.getVersion()).thenReturn("Theme-M1");

		assertThat(Utils.isMilestone(project)).isTrue();
	}

	@Test
	public void isMilestoneValidWithNumberDash() {
		when(project.getVersion()).thenReturn("1.0.0-M1");

		assertThat(Utils.isMilestone(project)).isTrue();
	}

	@Test
	public void isMilestoneInvalid() {
		when(project.getVersion()).thenReturn("1.0.0.M");

		assertThat(Utils.isMilestone(project)).isFalse();
	}

	@Test
	public void isReleaseCandidateValidWithDot() {
		when(project.getVersion()).thenReturn("1.0.0.RC1");

		assertThat(Utils.isMilestone(project)).isTrue();
	}

	@Test
	public void isReleaseCandidateValidWithNumberDash() {
		when(project.getVersion()).thenReturn("1.0.0-RC1");

		assertThat(Utils.isMilestone(project)).isTrue();
	}

	@Test
	public void isReleaseCandidateValidWithDash() {
		when(project.getVersion()).thenReturn("Theme-RC1");

		assertThat(Utils.isMilestone(project)).isTrue();
	}

	@Test
	public void isReleaseCandidateInvalid() {
		when(project.getVersion()).thenReturn("1.0.0.RC");

		assertThat(Utils.isMilestone(project)).isFalse();
	}

	@Test
	public void isReleaseValidWithDot() {
		when(project.getVersion()).thenReturn("1.0.0.RELEASE");

		assertThat(Utils.isRelease(project)).isTrue();
	}

	@Test
	public void isReleaseValidWithNoRelease() {
		when(project.getVersion()).thenReturn("1.0.0");

		assertThat(Utils.isRelease(project)).isTrue();
	}

	@Test
	public void isReleaseValidWithDash() {
		when(project.getVersion()).thenReturn("Theme-RELEASE");

		assertThat(Utils.isRelease(project)).isTrue();
	}

	@Test
	public void isServiceReleaseValid() {
		when(project.getVersion()).thenReturn("Theme-SR1");

		assertThat(Utils.isRelease(project)).isTrue();
	}
}
